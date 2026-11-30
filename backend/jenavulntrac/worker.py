"""Worker process: runs scan jobs and the scheduler (schedules, feed sync, risk-acceptance expiry)."""

import logging
import signal
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import psycopg
from sqlalchemy import delete, select, text

from .config import settings
from .db import SessionLocal
from .enrich import sync_kev
from .jobs import claim, enqueue, finish
from .models import DomainVerification, Finding, FindingEvent, Org, Project, Scan, Target
from .notify import notify_org, scan_summary_text
from .risk.ingest import ingest
from .scanners.base import EngineResult
from .scanners.engines import run_gitleaks, run_opengrep, run_osv, run_trivy_config, run_trivy_fs, run_trivy_image
from .scanners.zap import run_zap
from .source import SourceError, clone_repo, extract_zip, wipe

log = logging.getLogger("jvt.worker")
stop = threading.Event()
DOMAIN_VERIFY_MAX_AGE = timedelta(days=30)


def target_key(t: Target | None) -> str:
    return f"{t.kind}:{t.id}" if t else "import"


def upload_path(target_id: uuid.UUID) -> Path:
    return Path(settings.data_dir) / "uploads" / f"{target_id}.zip"


def _set_phase(db, scan: Scan, phase: str) -> None:
    scan.phase = phase
    db.commit()


def run_scan(scan_id: uuid.UUID) -> None:
    db = SessionLocal()
    workdir = Path(settings.work_dir) / str(scan_id)
    try:
        scan = db.get(Scan, scan_id)
        if not scan or scan.status in ("done", "failed"):
            return
        target = db.get(Target, scan.target_id) if scan.target_id else None
        if not target:
            raise SourceError("Scan target no longer exists")
        scan.status, scan.started_at, scan.error = "running", datetime.now(UTC), ""
        _set_phase(db, scan, "fetching")
        src, out = workdir / "src", workdir / "out"
        out.mkdir(parents=True, exist_ok=True)
        results: list[EngineResult] = []

        if target.kind in ("repo", "upload"):
            if target.kind == "repo":
                scan.commit_sha = clone_repo(target.ref, src, target.branch, target.scan_history, settings.max_repo_mb,
                                             allow_hosts=settings.repo_host_allowlist)
            else:
                extract_zip(upload_path(target.id), src, settings.max_upload_mb)
            _set_phase(db, scan, "scanning")
            groups = [
                lambda: [run_osv(src, out)],
                lambda: [run_trivy_fs(src, out), run_trivy_config(src, out)],  # trivy shares one cache lock
                lambda: [run_gitleaks(src, out, target.scan_history)],
                lambda: [run_opengrep(src, out)],
            ]
            with ThreadPoolExecutor(max_workers=2) as pool:
                for group_res in pool.map(lambda g: g(), groups):
                    results.extend(group_res)
        elif target.kind == "image":
            _set_phase(db, scan, "scanning")
            results.append(run_trivy_image(target.ref, out))
        elif target.kind == "website":
            host = target.ref.split("//", 1)[-1].split("/", 1)[0].split(":")[0].lower()
            dv = db.scalar(select(DomainVerification).where(DomainVerification.org_id == scan.org_id,
                                                            DomainVerification.domain == host))
            if not dv or not dv.verified_at or dv.verified_at < datetime.now(UTC) - DOMAIN_VERIFY_MAX_AGE:
                raise SourceError(f"Domain {host} is not verified (or verification is older than 30 days)")
            _set_phase(db, scan, "scanning")
            results.append(run_zap(target.ref, out))
        else:
            raise SourceError(f"Unknown target kind {target.kind}")

        _set_phase(db, scan, "analyzing")
        covered: dict[str, bool] = {}
        for r in results:
            for t in r.covers:
                covered[t] = covered.get(t, True) and r.status == "ok"
        complete = {t for t, ok in covered.items() if ok}
        findings = [f for r in results for f in r.findings]
        stats = ingest(db, scan, findings, target_key(target), complete, src if src.exists() else None)
        scan.sbom = next((r.sbom for r in results if r.sbom), None)
        if scan.sbom:
            stats["components"] = len(scan.sbom.get("components") or [])
        scan.scanner_runs = [r.summary() for r in results]
        scan.is_complete = all(r.status == "ok" for r in results)
        failed = [r.engine for r in results if r.status == "failed"]
        if failed and len(failed) == len(results):
            scan.status, scan.error = "failed", "; ".join(r.error for r in results if r.error)[:2000]
        else:
            scan.status = "done"
            if failed:
                scan.error = "Some engines failed: " + ", ".join(failed)
        scan.stats, scan.phase, scan.finished_at = stats, scan.status, datetime.now(UTC)
        db.commit()
        if stats.get("new_urgent"):
            project = db.get(Project, scan.project_id)
            notify_org(db, scan.org_id, f"JenaVulnTrac: {len(stats['new_urgent'])} new urgent findings",
                       scan_summary_text(project.name if project else "", scan.id, stats))
    except SourceError as e:
        db.rollback()
        _fail(db, scan_id, str(e))
    except Exception as e:  # noqa: BLE001 - a crash fails this scan only; the user can re-run it
        db.rollback()
        log.error("scan %s crashed: %s", scan_id, traceback.format_exc())
        _fail(db, scan_id, f"Internal error: {type(e).__name__}")
    finally:
        wipe(workdir)
        db.close()


def _fail(db, scan_id: uuid.UUID, msg: str) -> None:
    scan = db.get(Scan, scan_id)
    if scan:
        scan.status, scan.phase, scan.error, scan.finished_at = "failed", "failed", msg[:2000], datetime.now(UTC)
        db.commit()


# ------------------------------------------------------------------------------- scheduler
_last: dict[str, float] = {}


def _due(name: str, every_s: int) -> bool:
    now = time.monotonic()
    if now - _last.get(name, -1e12) >= every_s:
        _last[name] = now
        return True
    return False


def scheduler_tick() -> None:
    db = SessionLocal()
    try:
        # only one worker runs the scheduler at a time
        if not db.execute(text("SELECT pg_try_advisory_xact_lock(424242)")).scalar():
            return
        now = datetime.now(UTC)
        for t in db.scalars(select(Target).where(Target.schedule != "", Target.next_run_at <= now)):
            scan = Scan(org_id=t.org_id, project_id=t.project_id, target_id=t.id, trigger="schedule",
                        source_label=t.ref)
            db.add(scan)
            db.flush()
            enqueue(db, "scan", {"scan_id": str(scan.id)})
            t.next_run_at = now + (timedelta(days=7) if t.schedule == "weekly" else timedelta(days=1))
        for f in db.scalars(select(Finding).where(Finding.state == "accepted", Finding.risk_accepted_until < now)):
            db.add(FindingEvent(finding_id=f.id, org_id=f.org_id, kind="auto", from_state="accepted", to_state="open",
                                body="Risk acceptance expired"))
            f.state, f.state_reason, f.risk_accepted_until = "open", "Risk acceptance expired", None
            notify_org(db, f.org_id, "JenaVulnTrac: risk acceptance expired", f"{f.title}\n"
                       f"{settings.public_url}/app/findings/{f.id}")
        if settings.retention_days and _due("retention", 3600):
            cutoff = now - timedelta(days=settings.retention_days)
            demo_ids = select(Org.id).where(Org.is_demo.is_(True))
            db.execute(delete(Scan).where(Scan.created_at < cutoff, Scan.org_id.not_in(demo_ids)))
            db.execute(delete(Finding).where(Finding.last_seen_at < cutoff, Finding.org_id.not_in(demo_ids)))
        db.commit()
        if _due("kev", 3600):
            try:
                sync_kev(db)
            except Exception as e:  # noqa: BLE001 - feed outages must not stop the worker
                log.warning("KEV sync failed: %s", e)
    finally:
        db.close()


# ------------------------------------------------------------------------------- loop
def handle(job) -> None:
    if job.kind == "scan":
        run_scan(uuid.UUID(job.payload["scan_id"]))
    elif job.kind == "kev_sync":
        db = SessionLocal()
        try:
            sync_kev(db)
        finally:
            db.close()
    else:
        raise ValueError(f"unknown job kind {job.kind}")


def work_loop(n: int) -> None:
    dsn = settings.database_url.replace("postgresql+psycopg://", "postgresql://")
    listen = psycopg.connect(dsn, autocommit=True)
    listen.execute("LISTEN jvt_jobs")
    log.info("worker thread %d ready", n)
    while not stop.is_set():
        db = SessionLocal()
        try:
            job = claim(db)
            if job:
                err = ""
                try:
                    handle(job)
                except Exception as e:  # noqa: BLE001
                    err = f"{type(e).__name__}: {e}"
                finish(db, job, err)
                continue
        finally:
            db.close()
        for _ in listen.notifies(timeout=5, stop_after=1):
            pass


def main() -> None:
    logging.basicConfig(level=settings.log_level, format='{"t":"%(asctime)s","lvl":"%(levelname)s",'
                        '"log":"%(name)s","msg":"%(message)s"}')
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    Path(settings.work_dir).mkdir(parents=True, exist_ok=True)
    for leftover in Path(settings.work_dir).iterdir():  # crash leftovers
        wipe(leftover)
    threads = [threading.Thread(target=work_loop, args=(i,), daemon=True) for i in range(settings.worker_concurrency)]
    for t in threads:
        t.start()
    while not stop.is_set():
        try:
            scheduler_tick()
        except Exception:  # noqa: BLE001
            log.error("scheduler error: %s", traceback.format_exc())
        stop.wait(60)


if __name__ == "__main__":
    main()
