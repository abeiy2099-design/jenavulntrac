from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .. import __version__
from ..config import settings
from ..db import get_db
from ..deps import Principal, audit, require_session_user, require_user
from ..jobs import enqueue
from ..models import (
    ApiToken,
    AuditLog,
    FindingEvent,
    Job,
    Membership,
    Org,
    Scan,
    User,
    UserSession,
    VulnIntel,
)
from ..scanners.base import tool_version
from ..security import verify_password

router = APIRouter(tags=["account"])


class ProfileIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)


@router.patch("/me")
def update_profile(body: ProfileIn, db: Session = Depends(get_db), p: Principal = Depends(require_session_user)):
    assert p.user
    p.user.name = body.name.strip()
    db.commit()
    return {"ok": True}


@router.get("/me/export")
def export_my_data(request: Request, db: Session = Depends(get_db), p: Principal = Depends(require_session_user)):
    """Everything we hold about the signed-in person (privacy-law data access request)."""
    u = p.user
    assert u
    memberships = db.execute(select(Org.name, Org.id, Membership.role).join(Membership, Membership.org_id == Org.id)
                             .where(Membership.user_id == u.id)).all()
    sessions = db.scalars(select(UserSession).where(UserSession.user_id == u.id))
    tokens = db.scalars(select(ApiToken).where(ApiToken.user_id == u.id))
    events = db.scalars(select(FindingEvent).where(FindingEvent.actor_id == u.id).limit(5000))
    logs = db.scalars(select(AuditLog).where(AuditLog.actor_id == u.id).order_by(AuditLog.id.desc()).limit(5000))
    audit(db, request, p, "user.data_export", target_type="user", target_id=u.id)
    db.commit()
    data = {
        "exported_at": datetime.now(UTC).isoformat(),
        "account": {"id": str(u.id), "email": u.email, "name": u.name, "email_verified": u.email_verified,
                    "two_factor": u.totp_enabled, "github_linked": bool(u.github_id), "created_at": str(u.created_at)},
        "organizations": [{"id": str(i), "name": n, "role": r} for n, i, r in memberships],
        "sessions": [{"created_at": str(s.created_at), "last_seen_at": str(s.last_seen_at), "ip": s.ip,
                      "user_agent": s.user_agent} for s in sessions],
        "api_tokens": [{"name": t.name, "prefix": t.prefix, "created_at": str(t.created_at),
                        "expires_at": str(t.expires_at)} for t in tokens],
        "triage_activity": [{"finding_id": str(e.finding_id), "kind": e.kind, "to": e.to_state, "body": e.body,
                             "at": str(e.created_at)} for e in events],
        "audit_log": [{"action": a.action, "ip": a.ip, "at": str(a.created_at)} for a in logs],
    }
    return JSONResponse(data, headers={"Content-Disposition": 'attachment; filename="jenavulntrac-my-data.json"'})


class DeleteIn(BaseModel):
    password: str = Field(default="", max_length=128)
    confirm: str = Field(max_length=20)


@router.delete("/me")
def delete_account(body: DeleteIn, request: Request, response: Response, db: Session = Depends(get_db),
                   p: Principal = Depends(require_session_user)):
    u = p.user
    assert u
    if body.confirm != "DELETE":
        raise HTTPException(422, 'Type DELETE to confirm')
    if u.password_hash and not verify_password(body.password, u.password_hash):
        raise HTTPException(400, "Password is incorrect")
    # orgs where this user is the only member are deleted with all their data
    for m in db.scalars(select(Membership).where(Membership.user_id == u.id)).all():
        members = db.scalar(select(func.count()).select_from(Membership).where(Membership.org_id == m.org_id)) or 0
        if members == 1:
            org = db.get(Org, m.org_id)
            if org and not org.is_demo:
                db.delete(org)
        elif m.role == "owner":
            owners = db.scalar(select(func.count()).select_from(Membership).where(
                Membership.org_id == m.org_id, Membership.role == "owner")) or 0
            if owners <= 1:
                raise HTTPException(400, "You are the only owner of a shared organization. Make someone else an "
                                         "owner first, or delete that organization.")
    db.execute(delete(AuditLog).where(AuditLog.actor_id == u.id, AuditLog.org_id.is_(None)))
    audit(db, request, None, "user.deleted", target_type="user", target_id=u.id)
    db.delete(u)
    db.commit()
    response.delete_cookie(settings.cookie_name, path="/", secure=settings.cookie_secure, httponly=True, samesite="lax")
    return {"ok": True}


@router.get("/admin/health")
def admin_health(db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    if not (p.user and p.user.is_admin):
        raise HTTPException(403, "Instance admins only")
    jobs = dict(db.execute(select(Job.status, func.count()).group_by(Job.status)).all())
    kev = db.scalar(select(func.max(VulnIntel.updated_at)).where(VulnIntel.in_kev.is_(True)))
    kev_n = db.scalar(select(func.count()).select_from(VulnIntel).where(VulnIntel.in_kev.is_(True))) or 0
    day = datetime.now(UTC) - timedelta(days=1)
    scans = dict(db.execute(select(Scan.status, func.count()).where(Scan.created_at > day).group_by(Scan.status)).all())
    return {"version": __version__, "jobs": jobs, "scans_24h": scans, "kev_entries": kev_n, "kev_synced_at": kev,
            "users": db.scalar(select(func.count()).select_from(User)),
            "engines": {"trivy": tool_version(["trivy", "--version"]), "gitleaks": tool_version(["gitleaks", "version"]),
                        "osv-scanner": tool_version(["osv-scanner", "--version"]),
                        "opengrep": tool_version(["opengrep", "--version"])}}


@router.post("/admin/sync-kev")
def admin_sync_kev(db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    if not (p.user and p.user.is_admin):
        raise HTTPException(403, "Instance admins only")
    enqueue(db, "kev_sync", {})
    db.commit()
    return {"queued": True}

