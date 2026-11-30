import csv
import io
import uuid
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import case, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .. import __version__
from ..ai import PROMPT_VERSION, AiError, run_ai
from ..config import settings
from ..db import get_db
from ..deps import Principal, audit, authorize, get_principal, limiter, load, require_user
from ..models import AiProvider, AiUsage, Finding, FindingEvent, Membership, Org, Project, User
from ..risk.ingest import upgrade_target

router = APIRouter(tags=["findings"])
OPEN = ("open", "confirmed")
STATES = ("open", "confirmed", "false_positive", "accepted", "fixed", "ignored")
PRIO_ORDER = case({"P0": 0, "P1": 1, "P2": 2, "P3": 3, "P4": 4}, value=Finding.priority, else_=5)


def finding_out(f: Finding, brief: bool = True) -> dict:
    d = {"id": str(f.id), "project_id": str(f.project_id), "type": f.type, "rule_id": f.rule_id, "title": f.title,
         "severity": f.severity, "priority": f.priority, "priority_reason": f.priority_reason, "state": f.state,
         "due_at": f.due_at, "in_kev": f.in_kev, "epss": f.epss, "epss_percentile": f.epss_percentile,
         "package": f.package, "installed_version": f.installed_version, "fixed_version": f.fixed_version,
         "location": f.location, "sources": f.sources, "vuln_ids": f.vuln_ids, "cvss_score": f.cvss_score,
         "first_seen_at": f.first_seen_at, "last_seen_at": f.last_seen_at, "group_key": f.group_key,
         "owner_id": str(f.owner_id) if f.owner_id else None}
    if not brief:
        d.update({"description": f.description, "cvss_vector": f.cvss_vector, "cwe": f.cwe, "evidence": f.evidence,
                  "references": f.references, "remediation": f.remediation, "state_reason": f.state_reason,
                  "risk_accepted_until": f.risk_accepted_until, "fixed_at": f.fixed_at, "ai": f.ai,
                  "fingerprint": f.fingerprint})
    return d


def _filtered(q, state: str, priority: str, type_: str, search: str, kev: bool | None, has_fix: bool | None,
              overdue: bool | None, project_ids: list[uuid.UUID] | None = None):
    if state == "open" or not state:
        q = q.where(Finding.state.in_(OPEN))
    elif state != "all":
        states = [s for s in state.split(",") if s in STATES]
        q = q.where(Finding.state.in_(states))
    if priority:
        q = q.where(Finding.priority.in_(priority.split(",")))
    if type_:
        q = q.where(Finding.type.in_(type_.split(",")))
    if kev is not None:
        q = q.where(Finding.in_kev.is_(kev))
    if has_fix is not None:
        q = q.where((Finding.fixed_version != "") if has_fix else (Finding.fixed_version == ""))
    if overdue:
        q = q.where(Finding.due_at < datetime.now(UTC), Finding.state.in_(OPEN))
    if search:
        term = search.strip()[:100].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like = f"%{term}%"
        q = q.where(or_(Finding.title.ilike(like), Finding.rule_id.ilike(like), Finding.package.ilike(like),
                        Finding.location["file"].astext.ilike(like), Finding.location["url"].astext.ilike(like),
                        func.array_to_string(Finding.vuln_ids, " ").ilike(like)))
    if project_ids is not None:
        q = q.where(Finding.project_id.in_(project_ids))
    return q


def _sorted(q, sort: str):
    if sort == "due":
        return q.order_by(Finding.due_at.asc().nulls_last(), PRIO_ORDER)
    if sort == "epss":
        return q.order_by(Finding.epss.desc().nulls_last(), PRIO_ORDER)
    if sort == "recent":
        return q.order_by(Finding.first_seen_at.desc())
    return q.order_by(PRIO_ORDER, Finding.in_kev.desc(), Finding.epss.desc().nulls_last(),
                      Finding.cvss_score.desc().nulls_last(), Finding.first_seen_at.desc())


def _list(db: Session, base, state, priority, type, q, kev, has_fix, overdue, sort, offset, limit) -> dict:
    flt = _filtered(base, state, priority, type, q, kev, has_fix, overdue)
    total = db.scalar(select(func.count()).select_from(flt.subquery())) or 0
    rows = db.scalars(_sorted(flt, sort).offset(max(offset, 0)).limit(min(max(limit, 1), 500)))
    return {"total": total, "items": [finding_out(f) for f in rows]}


@router.get("/projects/{project_id}/findings")
def project_findings(project_id: uuid.UUID, state: str = "open", priority: str = "", type: str = "", q: str = "",
                     kev: bool | None = None, has_fix: bool | None = None, overdue: bool | None = None,
                     sort: str = "priority", offset: int = 0, limit: int = 100, db: Session = Depends(get_db),
                     p: Principal = Depends(get_principal)):
    pr = load(db, Project, project_id, p)
    return _list(db, select(Finding).where(Finding.project_id == pr.id), state, priority, type, q, kev, has_fix,
                 overdue, sort, offset, limit)


@router.get("/orgs/{org_id}/findings")
def org_findings(org_id: uuid.UUID, state: str = "open", priority: str = "", type: str = "", q: str = "",
                 kev: bool | None = None, has_fix: bool | None = None, overdue: bool | None = None,
                 sort: str = "priority", offset: int = 0, limit: int = 100, db: Session = Depends(get_db),
                 p: Principal = Depends(get_principal)):
    authorize(db, p, org_id)
    return _list(db, select(Finding).where(Finding.org_id == org_id), state, priority, type, q, kev, has_fix,
                 overdue, sort, offset, limit)


@router.get("/projects/{project_id}/upgrades")
def upgrade_groups(project_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    """One actionable line per vulnerable package version: 'upgrade X to Y fixes N issues'."""
    pr = load(db, Project, project_id, p)
    rows = db.scalars(select(Finding).where(Finding.project_id == pr.id, Finding.state.in_(OPEN),
                                            Finding.group_key != ""))
    groups: dict[str, dict] = {}
    for f in rows:
        g = groups.setdefault(f.group_key, {"group_key": f.group_key, "package": f.package, "type": f.type,
                                            "installed_version": f.installed_version, "count": 0, "priority": "P4",
                                            "fixed": [], "in_kev": False, "finding_ids": [],
                                            "file": f.location.get("file", "")})
        g["count"] += 1
        g["priority"] = min(g["priority"], f.priority)
        g["in_kev"] = g["in_kev"] or f.in_kev
        g["finding_ids"].append(str(f.id))
        if f.fixed_version:
            g["fixed"].append(f.fixed_version)
    out = []
    for g in groups.values():
        g["upgrade_to"] = upgrade_target(g.pop("fixed"), g["installed_version"])
        out.append(g)
    return sorted(out, key=lambda g: (g["priority"], -g["count"]))


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    f = load(db, Finding, finding_id, p)
    events = db.execute(select(FindingEvent, User.name, User.email).outerjoin(User, User.id == FindingEvent.actor_id)
                        .where(FindingEvent.finding_id == f.id).order_by(FindingEvent.created_at)).all()
    pr = db.get(Project, f.project_id)
    out = finding_out(f, brief=False)
    out["project"] = {"id": str(pr.id), "name": pr.name, "internet_facing": pr.internet_facing} if pr else None
    out["events"] = [{"id": str(e.id), "kind": e.kind, "from": e.from_state, "to": e.to_state, "body": e.body,
                      "actor": (n or em) if (n or em) else "JenaVulnTrac", "created_at": e.created_at}
                     for e, n, em in events]
    return out


class TriageIn(BaseModel):
    state: str | None = Field(default=None, pattern="^(open|confirmed|false_positive|accepted|fixed)$")
    reason: str = Field(default="", max_length=2000)
    risk_accepted_until: datetime | None = None
    owner_id: uuid.UUID | None = None
    clear_owner: bool = False


def _apply_triage(db: Session, f: Finding, body: TriageIn, p: Principal) -> None:
    now = datetime.now(UTC)
    if body.state and body.state != f.state:
        if len(body.reason.strip()) < 3:
            raise HTTPException(422, "Add a short reason for this change (it goes in the audit trail)")
        if body.state == "accepted":
            until = body.risk_accepted_until
            if not until:
                raise HTTPException(422, "Accepted risk needs an expiry date")
            if until.tzinfo is None:
                until = until.replace(tzinfo=UTC)
            if until <= now or until > now + timedelta(days=365):
                raise HTTPException(422, "Risk acceptance must expire within the next 365 days")
            f.risk_accepted_until = until
        else:
            f.risk_accepted_until = None
        db.add(FindingEvent(finding_id=f.id, org_id=f.org_id, actor_id=p.user_id, kind="state", from_state=f.state,
                            to_state=body.state, body=body.reason.strip()))
        f.state, f.state_reason = body.state, body.reason.strip()
        f.fixed_at = now if body.state == "fixed" else None
    if body.owner_id or body.clear_owner:
        if body.owner_id and not db.get(Membership, (f.org_id, body.owner_id)):
            raise HTTPException(422, "The owner must be a member of this organization")
        f.owner_id = None if body.clear_owner else body.owner_id
        db.add(FindingEvent(finding_id=f.id, org_id=f.org_id, actor_id=p.user_id, kind="assign",
                            body="Unassigned" if body.clear_owner else "Assigned"))


@router.patch("/findings/{finding_id}")
def triage(finding_id: uuid.UUID, body: TriageIn, request: Request, db: Session = Depends(get_db),
           p: Principal = Depends(require_user)):
    f = load(db, Finding, finding_id, p, "member", write=True)
    old = f.state
    _apply_triage(db, f, body, p)
    audit(db, request, p, "finding.triage", f.org_id, "finding", f.id, old=old, new=f.state)
    db.commit()
    return get_finding(f.id, db, p)


class BulkIn(TriageIn):
    ids: list[uuid.UUID] = Field(min_length=1, max_length=500)


@router.post("/findings/bulk")
def bulk(body: BulkIn, request: Request, db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    changed = 0
    for fid in body.ids:
        f = load(db, Finding, fid, p, "member", write=True)
        old = f.state
        _apply_triage(db, f, body, p)
        changed += int(old != f.state or bool(body.owner_id or body.clear_owner))
    audit(db, request, p, "finding.bulk_triage", None, "finding", "", count=len(body.ids), state=body.state)
    db.commit()
    return {"updated": changed}


class CommentIn(BaseModel):
    body: str = Field(min_length=1, max_length=5000)


@router.post("/findings/{finding_id}/comments", status_code=201)
def comment(finding_id: uuid.UUID, body: CommentIn, request: Request, db: Session = Depends(get_db),
            p: Principal = Depends(require_user)):
    f = load(db, Finding, finding_id, p, "member", write=True)
    db.add(FindingEvent(finding_id=f.id, org_id=f.org_id, actor_id=p.user_id, kind="comment", body=body.body))
    db.commit()
    return {"ok": True}


@router.post("/findings/{finding_id}/ai/{task}")
def ai_task(finding_id: uuid.UUID, task: str, request: Request, refresh: bool = Query(False),
            db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    if task not in ("explain", "fix", "triage"):
        raise HTTPException(404, "Unknown AI task")
    f = load(db, Finding, finding_id, p)
    org = db.get(Org, f.org_id)
    cached = (f.ai or {}).get(task)
    if cached and (not refresh or (org and org.is_demo)):
        return cached
    if org and org.is_demo:
        raise HTTPException(403, "Live AI is off on the public demo. Connect your own key in your workspace.")
    authorize(db, p, f.org_id, "member", write=True)
    provider = db.get(AiProvider, f.org_id)
    if not provider:
        raise HTTPException(409, "Connect an AI provider first (Settings → AI). It's optional; everything else "
                                 "works without it.")
    limiter.check(f"ai:{p.user_id}", 30, 300)
    day = datetime.now(UTC).date().isoformat()
    stmt = insert(AiUsage).values(org_id=f.org_id, day=day, calls=1)
    calls = db.execute(stmt.on_conflict_do_update(index_elements=["org_id", "day"],
                                                  set_={"calls": AiUsage.calls + 1}).returning(AiUsage.calls)).scalar()
    db.commit()
    if settings.ai_daily_cap and (calls or 0) > settings.ai_daily_cap:
        raise HTTPException(429, f"Daily AI limit reached ({settings.ai_daily_cap} calls)")
    try:
        result = run_ai(provider, task, f)
    except AiError as e:
        raise HTTPException(502, str(e)) from e
    result |= {"model": provider.model, "provider": provider.kind, "prompt_version": PROMPT_VERSION,
               "generated_at": datetime.now(UTC).isoformat()}
    f.ai = {**(f.ai or {}), task: result}
    audit(db, request, p, "ai.call", f.org_id, "finding", f.id, task=task, model=provider.model)
    db.commit()
    return result


# ---- exports ---------------------------------------------------------------------------
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
VEX_STATE = {"fixed": "resolved", "false_positive": "false_positive", "accepted": "exploitable",
             "confirmed": "exploitable", "open": "in_triage", "ignored": "not_affected"}


def to_sarif(findings: list[Finding]) -> dict:
    rules, results = {}, []
    for f in findings:
        rules.setdefault(f.rule_id, {"id": f.rule_id, "shortDescription": {"text": f.title[:200]},
                                     "properties": {"tags": ["security", f.type, *f.cwe]}})
        loc = f.location or {}
        phys = {"artifactLocation": {"uri": loc.get("file") or loc.get("url") or "unknown"}}
        if loc.get("start_line"):
            phys["region"] = {"startLine": int(loc["start_line"])}
        results.append({"ruleId": f.rule_id, "level": SARIF_LEVEL.get(f.severity, "warning"),
                        "message": {"text": f"[{f.priority}] {f.title}"}, "locations": [{"physicalLocation": phys}],
                        "partialFingerprints": {"jenavulntrac/v1": f.fingerprint},
                        "properties": {"priority": f.priority, "state": f.state, "in_kev": f.in_kev}})
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "JenaVulnTrac", "version": __version__,
                                          "informationUri": "https://vulntrac.jenatechs.us",
                                          "rules": list(rules.values())}}, "results": results}]}


def to_vex(project: Project, findings: list[Finding]) -> dict:
    vulns = []
    for f in findings:
        if f.type not in ("sca", "image"):
            continue
        ref = f"pkg:{f.package}@{f.installed_version}"
        analysis = {"state": VEX_STATE.get(f.state, "in_triage"), "detail": f.state_reason[:1000]}
        if f.state == "accepted":
            analysis["response"] = ["will_not_fix"]
        vulns.append({"id": f.rule_id, "source": {"name": "JenaVulnTrac"}, "affects": [{"ref": ref}],
                      "ratings": [{"score": f.cvss_score, "severity": f.severity}] if f.cvss_score else
                      [{"severity": f.severity}], "analysis": analysis})
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"timestamp": datetime.now(UTC).isoformat(), "component": {"type": "application",
                                                                                    "name": project.name}},
            "vulnerabilities": vulns}


@router.get("/projects/{project_id}/export")
def export(project_id: uuid.UUID, format: str = "csv", state: str = "all", db: Session = Depends(get_db),
           p: Principal = Depends(get_principal)):
    pr = load(db, Project, project_id, p)
    flt = _filtered(select(Finding).where(Finding.project_id == pr.id), state, "", "", "", None, None, None)
    findings = list(db.scalars(_sorted(flt, "priority").limit(20000)))
    name = f"jenavulntrac-{pr.name.lower().replace(' ', '-')[:40]}"
    if format == "json":
        return JSONResponse([finding_out(f, brief=False) | {"ai": None} for f in findings],
                            headers={"Content-Disposition": f'attachment; filename="{name}.json"'})
    if format == "sarif":
        return JSONResponse(to_sarif(findings), headers={"Content-Disposition": f'attachment; filename="{name}.sarif"'})
    if format == "vex":
        return JSONResponse(to_vex(pr, findings),
                            headers={"Content-Disposition": f'attachment; filename="{name}.vex.cdx.json"'})
    if format != "csv":
        raise HTTPException(422, "format must be csv, json, sarif or vex")
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["priority", "severity", "state", "type", "title", "rule_id", "vuln_ids", "package", "installed",
                "fixed", "location", "in_kev", "epss", "due_at", "first_seen", "priority_reason"])
    for f in findings:
        loc = f.location.get("file") or f.location.get("url") or ""
        if f.location.get("start_line"):
            loc += f":{f.location['start_line']}"
        row = [f.priority, f.severity, f.state, f.type, f.title, f.rule_id, " ".join(f.vuln_ids), f.package,
               f.installed_version, f.fixed_version, loc, f.in_kev, f.epss if f.epss is not None else "",
               f.due_at.date().isoformat() if f.due_at else "", f.first_seen_at.date().isoformat(), f.priority_reason]
        # neutralize spreadsheet formula injection from scanned content
        w.writerow([("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@") else c for c in row])
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}.csv"'})
