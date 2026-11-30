import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..deps import Principal, audit, authorize, get_principal, limiter, load, require_user
from ..jobs import enqueue
from ..models import DomainVerification, Finding, IgnoreRule, Project, Scan, Target
from ..netguard import BlockedAddress, check_url
from ..risk.ingest import ingest
from ..scanners.importers import FORMATS, ImportErrorBadFile, parse_import
from ..worker import upload_path

router = APIRouter(tags=["projects"])
OPEN = ("open", "confirmed")


def project_out(db: Session, pr: Project) -> dict:
    counts = dict(db.execute(select(Finding.priority, func.count()).where(
        Finding.project_id == pr.id, Finding.state.in_(OPEN)).group_by(Finding.priority)).all())
    last = db.scalar(select(Scan).where(Scan.project_id == pr.id).order_by(Scan.created_at.desc()).limit(1))
    return {"id": str(pr.id), "org_id": str(pr.org_id), "name": pr.name, "description": pr.description,
            "internet_facing": pr.internet_facing, "criticality": pr.criticality, "tags": pr.tags,
            "created_at": pr.created_at, "open_by_priority": counts, "open_total": sum(counts.values()),
            "last_scan": {"id": str(last.id), "status": last.status, "created_at": last.created_at} if last else None}


def target_out(t: Target) -> dict:
    return {"id": str(t.id), "kind": t.kind, "ref": t.ref, "branch": t.branch, "scan_history": t.scan_history,
            "schedule": t.schedule, "next_run_at": t.next_run_at, "created_at": t.created_at}


def scan_out(s: Scan, full: bool = False) -> dict:
    d = {"id": str(s.id), "project_id": str(s.project_id), "target_id": str(s.target_id) if s.target_id else None,
         "status": s.status, "phase": s.phase, "trigger": s.trigger, "source_label": s.source_label,
         "commit_sha": s.commit_sha, "is_complete": s.is_complete, "stats": s.stats, "error": s.error,
         "scanner_runs": s.scanner_runs, "created_at": s.created_at, "started_at": s.started_at,
         "finished_at": s.finished_at, "has_sbom": s.sbom is not None}
    return d


class ProjectIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    internet_facing: bool = True
    criticality: str = Field(default="medium", pattern="^(low|medium|high)$")
    tags: list[str] = Field(default_factory=list, max_length=20)


class ProjectPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    internet_facing: bool | None = None
    criticality: str | None = Field(default=None, pattern="^(low|medium|high)$")
    tags: list[str] | None = Field(default=None, max_length=20)


@router.get("/orgs/{org_id}/projects")
def list_projects(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    authorize(db, p, org_id)
    rows = db.scalars(select(Project).where(Project.org_id == org_id).order_by(Project.name))
    return [project_out(db, pr) for pr in rows]


@router.post("/orgs/{org_id}/projects", status_code=201)
def create_project(org_id: uuid.UUID, body: ProjectIn, request: Request, db: Session = Depends(get_db),
                   p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "member", write=True)
    if settings.limit_projects:
        n = db.scalar(select(func.count()).select_from(Project).where(Project.org_id == org_id)) or 0
        if n >= settings.limit_projects:
            raise HTTPException(403, f"This instance allows {settings.limit_projects} projects per organization")
    pr = Project(org_id=org_id, name=body.name.strip(), description=body.description,
                 internet_facing=body.internet_facing, criticality=body.criticality,
                 tags=[t.strip()[:40] for t in body.tags if t.strip()])
    db.add(pr)
    db.flush()
    audit(db, request, p, "project.create", org_id, "project", pr.id, name=pr.name)
    db.commit()
    return project_out(db, pr)


@router.get("/projects/{project_id}")
def get_project(project_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    pr = load(db, Project, project_id, p)
    out = project_out(db, pr)
    out["targets"] = [target_out(t) for t in db.scalars(select(Target).where(Target.project_id == pr.id)
                                                          .order_by(Target.created_at))]
    return out


@router.patch("/projects/{project_id}")
def patch_project(project_id: uuid.UUID, body: ProjectPatch, request: Request, db: Session = Depends(get_db),
                  p: Principal = Depends(require_user)):
    pr = load(db, Project, project_id, p, "member", write=True)
    for k, v in body.model_dump(exclude_none=True).items():
        setattr(pr, k, v)
    audit(db, request, p, "project.update", pr.org_id, "project", pr.id, **body.model_dump(exclude_none=True))
    db.commit()
    return project_out(db, pr)


@router.delete("/projects/{project_id}")
def delete_project(project_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   p: Principal = Depends(require_user)):
    pr = load(db, Project, project_id, p, "admin", write=True)
    audit(db, request, p, "project.delete", pr.org_id, "project", pr.id, name=pr.name)
    db.delete(pr)
    db.commit()
    return {"ok": True}


# ---- targets ---------------------------------------------------------------------------
class TargetIn(BaseModel):
    kind: str = Field(pattern="^(repo|image|website)$")
    ref: str = Field(min_length=3, max_length=500)
    branch: str = Field(default="", max_length=200)
    scan_history: bool = False
    schedule: str = Field(default="", pattern="^(|daily|weekly)$")


class TargetPatch(BaseModel):
    branch: str | None = Field(default=None, max_length=200)
    scan_history: bool | None = None
    schedule: str | None = Field(default=None, pattern="^(|daily|weekly)$")


def _validate_target(db: Session, org_id: uuid.UUID, body: TargetIn) -> str:
    ref = body.ref.strip()
    if body.kind == "repo":
        if not ref.startswith("https://"):
            raise HTTPException(422, "Use the HTTPS clone URL, for example https://github.com/owner/repo")
        try:
            check_url(ref, ("https",), settings.repo_host_allowlist)
        except BlockedAddress as e:
            raise HTTPException(422, str(e)) from e
        if body.branch.startswith("-"):
            raise HTTPException(422, "Invalid branch name")
    elif body.kind == "image":
        if ref.startswith("-") or any(c.isspace() for c in ref) or len(ref) > 300:
            raise HTTPException(422, "Enter an image reference like nginx:1.27 or ghcr.io/owner/app:tag")
    else:
        if not ref.startswith(("https://", "http://")):
            raise HTTPException(422, "Enter the site URL, for example https://app.example.com")
        host = ref.split("//", 1)[1].split("/", 1)[0].split(":")[0].lower()
        dv = db.scalar(select(DomainVerification).where(DomainVerification.org_id == org_id,
                                                        DomainVerification.domain == host))
        if not dv or not dv.verified_at:
            raise HTTPException(422, f"Verify that you own {host} first (Settings → Domains). "
                                     "Website scans only run against verified domains.")
    return ref


@router.post("/projects/{project_id}/targets", status_code=201)
def add_target(project_id: uuid.UUID, body: TargetIn, request: Request, db: Session = Depends(get_db),
               p: Principal = Depends(require_user)):
    pr = load(db, Project, project_id, p, "member", write=True)
    ref = _validate_target(db, pr.org_id, body)
    t = Target(org_id=pr.org_id, project_id=pr.id, kind=body.kind, ref=ref, branch=body.branch.strip(),
               scan_history=body.scan_history, schedule=body.schedule,
               next_run_at=datetime.now(UTC) + timedelta(days=1) if body.schedule else None)
    db.add(t)
    db.flush()
    audit(db, request, p, "target.add", pr.org_id, "target", t.id, kind=t.kind, ref=ref)
    db.commit()
    return target_out(t)


@router.patch("/targets/{target_id}")
def patch_target(target_id: uuid.UUID, body: TargetPatch, request: Request, db: Session = Depends(get_db),
                 p: Principal = Depends(require_user)):
    t = load(db, Target, target_id, p, "member", write=True)
    if body.branch is not None:
        if body.branch.startswith("-"):
            raise HTTPException(422, "Invalid branch name")
        t.branch = body.branch.strip()
    if body.scan_history is not None:
        t.scan_history = body.scan_history
    if body.schedule is not None:
        t.schedule = body.schedule
        t.next_run_at = datetime.now(UTC) + timedelta(days=1) if body.schedule else None
    audit(db, request, p, "target.update", t.org_id, "target", t.id)
    db.commit()
    return target_out(t)


@router.delete("/targets/{target_id}")
def delete_target(target_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  p: Principal = Depends(require_user)):
    t = load(db, Target, target_id, p, "member", write=True)
    audit(db, request, p, "target.delete", t.org_id, "target", t.id)
    upload_path(t.id).unlink(missing_ok=True)
    db.delete(t)
    db.commit()
    return {"ok": True}


# ---- scans -----------------------------------------------------------------------------
def _check_quota(db: Session, org_id: uuid.UUID) -> None:
    if not settings.limit_scans_per_day:
        return
    n = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.org_id == org_id, Scan.created_at > datetime.now(UTC) - timedelta(days=1))) or 0
    if n >= settings.limit_scans_per_day:
        raise HTTPException(429, f"Daily scan limit reached ({settings.limit_scans_per_day} per day on this instance)")
    running = db.scalar(select(func.count()).select_from(Scan).where(
        Scan.org_id == org_id, Scan.status.in_(["queued", "running"]))) or 0
    if settings.demo_mode and running >= 1:
        raise HTTPException(429, "A scan is already running for this organization. Wait for it to finish.")


def _start_scan(db: Session, t: Target, p: Principal, trigger: str = "manual") -> Scan:
    _check_quota(db, t.org_id)
    scan = Scan(org_id=t.org_id, project_id=t.project_id, target_id=t.id, trigger=trigger,
                source_label=t.ref if t.kind != "upload" else f"upload: {t.ref}", created_by=p.user_id)
    db.add(scan)
    db.flush()
    enqueue(db, "scan", {"scan_id": str(scan.id)})
    return scan


@router.post("/targets/{target_id}/scans", status_code=201)
def scan_target(target_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                p: Principal = Depends(require_user)):
    t = load(db, Target, target_id, p, "member", write=True)
    limiter.check(f"scan:{p.user_id}", 20, 3600)
    scan = _start_scan(db, t, p, "ci" if p.token else "manual")
    audit(db, request, p, "scan.start", t.org_id, "scan", scan.id, target=t.ref)
    db.commit()
    return scan_out(scan)


@router.post("/projects/{project_id}/upload", status_code=201)
async def upload_zip(project_id: uuid.UUID, request: Request, file: UploadFile = File(...),
                     db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    pr = load(db, Project, project_id, p, "member", write=True)
    limiter.check(f"scan:{p.user_id}", 20, 3600)
    name = Path(file.filename or "upload.zip").name[:200]
    if not name.lower().endswith(".zip"):
        raise HTTPException(422, "Upload a .zip file of your source code")
    t = db.scalar(select(Target).where(Target.project_id == pr.id, Target.kind == "upload"))
    if not t:
        t = Target(org_id=pr.org_id, project_id=pr.id, kind="upload", ref=name)
        db.add(t)
        db.flush()
    t.ref = name
    dest = upload_path(t.id)
    dest.parent.mkdir(parents=True, exist_ok=True)
    limit = settings.max_upload_mb * 1024 * 1024
    size = 0
    with open(dest, "wb") as out:
        while chunk := await file.read(1024 * 1024):
            size += len(chunk)
            if size > limit:
                out.close()
                dest.unlink(missing_ok=True)
                raise HTTPException(413, f"Upload is larger than {settings.max_upload_mb} MB")
            out.write(chunk)
    scan = _start_scan(db, t, p)
    audit(db, request, p, "scan.upload", pr.org_id, "scan", scan.id, file=name, bytes=size)
    db.commit()
    return scan_out(scan)


@router.post("/projects/{project_id}/imports", status_code=201)
async def import_results(project_id: uuid.UUID, request: Request, format: str = Form(...),
                         file: UploadFile = File(...), label: str = Form(default=""),
                         db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    """Import another tool's results (or `jvt scan` output). Processed immediately."""
    pr = load(db, Project, project_id, p, "member", write=True)
    limiter.check(f"import:{p.user_id}", 60, 3600)
    raw = await file.read(50 * 1024 * 1024 + 1)
    if len(raw) > 50 * 1024 * 1024:
        raise HTTPException(413, "Import files are limited to 50 MB")
    if format not in FORMATS:
        raise HTTPException(422, f"format must be one of: {', '.join(FORMATS)}")
    try:
        items = parse_import(format, raw)
    except ImportErrorBadFile as e:
        raise HTTPException(422, str(e)) from e
    scan = Scan(org_id=pr.org_id, project_id=pr.id, trigger="ci" if format == "jvt" else "import", status="running",
                source_label=(label or f"{format} import: {file.filename or ''}")[:500], created_by=p.user_id,
                started_at=datetime.now(UTC))
    db.add(scan)
    db.flush()
    target_key = f"import:{label or format}"[:200]
    types = {i.type for i in items}
    # a jvt upload is a complete scan of the types it ran, so missing findings can auto-close
    complete = types if format == "jvt" else set()
    scan.stats = ingest(db, scan, items, target_key, complete)
    scan.status, scan.phase, scan.is_complete, scan.finished_at = "done", "done", bool(complete), datetime.now(UTC)
    scan.scanner_runs = [{"engine": f"import:{format}", "status": "ok", "count": len(items)}]
    audit(db, request, p, "scan.import", pr.org_id, "scan", scan.id, format=format, count=len(items))
    db.commit()
    return scan_out(scan)


@router.get("/projects/{project_id}/scans")
def list_scans(project_id: uuid.UUID, limit: int = 50, db: Session = Depends(get_db),
               p: Principal = Depends(get_principal)):
    pr = load(db, Project, project_id, p)
    rows = db.scalars(select(Scan).where(Scan.project_id == pr.id).order_by(Scan.created_at.desc())
                      .limit(min(limit, 200)))
    return [scan_out(s) for s in rows]


@router.get("/scans/{scan_id}")
def get_scan(scan_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    return scan_out(load(db, Scan, scan_id, p), full=True)


@router.get("/scans/{scan_id}/sbom")
def get_sbom(scan_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    s = load(db, Scan, scan_id, p)
    if not s.sbom:
        raise HTTPException(404, "This scan has no SBOM")
    return JSONResponse(s.sbom, headers={"Content-Disposition": f'attachment; filename="sbom-{s.id}.cdx.json"'})


@router.get("/projects/{project_id}/sbom")
def project_components(project_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    """Components from the latest scan that produced an SBOM."""
    pr = load(db, Project, project_id, p)
    s = db.scalar(select(Scan).where(Scan.project_id == pr.id, Scan.sbom.is_not(None))
                  .order_by(Scan.created_at.desc()).limit(1))
    if not s:
        return {"scan_id": None, "components": []}
    comps = []
    for c in (s.sbom or {}).get("components") or []:
        lic = [(x.get("license") or {}).get("id") or (x.get("license") or {}).get("name") or x.get("expression")
               for x in c.get("licenses") or []]
        comps.append({"name": c.get("name"), "version": c.get("version"), "purl": c.get("purl", ""),
                      "type": c.get("type"), "licenses": [x for x in lic if x]})
    return {"scan_id": str(s.id), "created_at": s.created_at, "components": comps}


# ---- ignore rules ----------------------------------------------------------------------
class IgnoreIn(BaseModel):
    path_glob: str = Field(default="", max_length=300)
    rule_id: str = Field(default="", max_length=300)
    package: str = Field(default="", max_length=300)
    vuln_id: str = Field(default="", max_length=100)
    reason: str = Field(min_length=3, max_length=500)
    expires_at: datetime | None = None
    org_wide: bool = False


def rule_out(r: IgnoreRule) -> dict:
    return {"id": str(r.id), "project_id": str(r.project_id) if r.project_id else None, "path_glob": r.path_glob,
            "rule_id": r.rule_id, "package": r.package, "vuln_id": r.vuln_id, "reason": r.reason,
            "expires_at": r.expires_at, "created_at": r.created_at}


@router.get("/projects/{project_id}/ignore-rules")
def list_rules(project_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    pr = load(db, Project, project_id, p)
    rows = db.scalars(select(IgnoreRule).where(IgnoreRule.org_id == pr.org_id, (IgnoreRule.project_id == pr.id) |
                                               IgnoreRule.project_id.is_(None)).order_by(IgnoreRule.created_at))
    return [rule_out(r) for r in rows]


@router.post("/projects/{project_id}/ignore-rules", status_code=201)
def add_rule(project_id: uuid.UUID, body: IgnoreIn, request: Request, db: Session = Depends(get_db),
             p: Principal = Depends(require_user)):
    pr = load(db, Project, project_id, p, "admin" if body.org_wide else "member", write=True)
    if not any([body.path_glob, body.rule_id, body.package, body.vuln_id]):
        raise HTTPException(422, "Set at least one of path, rule, package or vulnerability id")
    r = IgnoreRule(org_id=pr.org_id, project_id=None if body.org_wide else pr.id, path_glob=body.path_glob.strip(),
                   rule_id=body.rule_id.strip(), package=body.package.strip(), vuln_id=body.vuln_id.strip(),
                   reason=body.reason.strip(), expires_at=body.expires_at, created_by=p.user_id)
    db.add(r)
    db.flush()
    audit(db, request, p, "ignore_rule.add", pr.org_id, "ignore_rule", r.id, **rule_out(r) | {"created_at": None,
                                                                                             "expires_at": None})
    db.commit()
    return rule_out(r)


@router.delete("/ignore-rules/{rule_id}")
def delete_rule(rule_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                p: Principal = Depends(require_user)):
    r = load(db, IgnoreRule, rule_id, p, "member" if r_is_project(db, rule_id) else "admin", write=True)
    audit(db, request, p, "ignore_rule.remove", r.org_id, "ignore_rule", r.id)
    db.delete(r)
    db.commit()
    return {"ok": True}


def r_is_project(db: Session, rule_id: uuid.UUID) -> bool:
    r = db.get(IgnoreRule, rule_id)
    return bool(r and r.project_id)
