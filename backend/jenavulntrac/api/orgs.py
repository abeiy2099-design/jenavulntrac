import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta

import dns.exception
import dns.resolver
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from ..ai import ANTHROPIC_MODELS
from ..db import get_db
from ..deps import ROLE_RANK, Principal, audit, authorize, get_principal, load, require_user
from ..models import (
    AiProvider,
    AuditLog,
    DomainVerification,
    Finding,
    Membership,
    NotificationChannel,
    Org,
    Project,
    Scan,
    User,
)
from ..netguard import BlockedAddress, check_url, normalize_domain
from ..risk.policy import DEFAULT_SLA_DAYS
from ..security import decrypt, encrypt

router = APIRouter(tags=["orgs"])
OPEN = ("open", "confirmed")


def org_out(o: Org, role: str) -> dict:
    return {"id": str(o.id), "name": o.name, "slug": o.slug, "is_demo": o.is_demo, "role": role,
            "sla_days": {**DEFAULT_SLA_DAYS, **(o.sla_days or {})}, "created_at": o.created_at}


class OrgCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)


class OrgPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    sla_days: dict[str, int | None] | None = None


@router.post("/orgs", status_code=201)
def create_org(body: OrgCreate, request: Request, db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    if p.token:
        raise HTTPException(403, "Not allowed with an API token")
    slug = re.sub(r"[^a-z0-9]+", "-", body.name.lower()).strip("-")[:40] or "org"
    org = Org(name=body.name, slug=f"{slug}-{secrets.token_hex(3)}")
    db.add(org)
    db.flush()
    db.add(Membership(org_id=org.id, user_id=p.user_id, role="owner"))
    audit(db, request, p, "org.create", org.id, "org", org.id)
    db.commit()
    return org_out(org, "owner")


@router.get("/orgs/{org_id}")
def get_org(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    role = authorize(db, p, org_id)
    org = db.get(Org, org_id)
    assert org
    return org_out(org, role)


@router.patch("/orgs/{org_id}")
def patch_org(org_id: uuid.UUID, body: OrgPatch, request: Request, db: Session = Depends(get_db),
              p: Principal = Depends(require_user)):
    role = authorize(db, p, org_id, "admin", write=True)
    org = db.get(Org, org_id)
    assert org
    if body.name:
        org.name = body.name
    if body.sla_days is not None:
        clean = {}
        for k, v in body.sla_days.items():
            if k not in DEFAULT_SLA_DAYS or (v is not None and not 1 <= v <= 365):
                raise HTTPException(422, "SLA days must be P0-P4 with values from 1 to 365 (or empty)")
            clean[k] = v
        org.sla_days = clean
    audit(db, request, p, "org.update", org.id, "org", org.id, sla_days=body.sla_days)
    db.commit()
    return org_out(org, role)


@router.delete("/orgs/{org_id}")
def delete_org(org_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
               p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "owner", write=True)
    org = db.get(Org, org_id)
    audit(db, request, p, "org.delete", None, "org", org_id)
    db.delete(org)
    db.commit()
    return {"ok": True}


# ---- members ------------------------------------------------------------------------
class MemberIn(BaseModel):
    email: str = Field(max_length=320)
    role: str = Field(pattern="^(owner|admin|member|viewer)$")


class RoleIn(BaseModel):
    role: str = Field(pattern="^(owner|admin|member|viewer)$")


@router.get("/orgs/{org_id}/members")
def list_members(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "member")
    rows = db.execute(select(User, Membership.role).join(Membership, Membership.user_id == User.id)
                      .where(Membership.org_id == org_id).order_by(User.email)).all()
    return [{"user_id": str(u.id), "email": u.email, "name": u.name, "role": r, "totp_enabled": u.totp_enabled}
            for u, r in rows]


def _owner_count(db: Session, org_id: uuid.UUID) -> int:
    return db.scalar(select(func.count()).select_from(Membership).where(Membership.org_id == org_id,
                                                                          Membership.role == "owner")) or 0


@router.post("/orgs/{org_id}/members", status_code=201)
def add_member(org_id: uuid.UUID, body: MemberIn, request: Request, db: Session = Depends(get_db),
               p: Principal = Depends(require_user)):
    role = authorize(db, p, org_id, "admin", write=True)
    if body.role == "owner" and role != "owner":
        raise HTTPException(403, "Only owners can add owners")
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if not user:
        raise HTTPException(404, "No account uses this email yet. Ask them to sign up, then add them.")
    if db.get(Membership, (org_id, user.id)):
        raise HTTPException(409, "Already a member")
    db.add(Membership(org_id=org_id, user_id=user.id, role=body.role))
    audit(db, request, p, "member.add", org_id, "user", user.id, role=body.role)
    db.commit()
    return {"ok": True}


@router.patch("/orgs/{org_id}/members/{user_id}")
def set_role(org_id: uuid.UUID, user_id: uuid.UUID, body: RoleIn, request: Request, db: Session = Depends(get_db),
             p: Principal = Depends(require_user)):
    role = authorize(db, p, org_id, "admin", write=True)
    m = db.get(Membership, (org_id, user_id))
    if not m:
        raise HTTPException(404, "Not found")
    if "owner" in (body.role, m.role) and role != "owner":
        raise HTTPException(403, "Only owners can change owner roles")
    if m.role == "owner" and body.role != "owner" and _owner_count(db, org_id) <= 1:
        raise HTTPException(400, "An organization needs at least one owner")
    audit(db, request, p, "member.role", org_id, "user", user_id, old=m.role, new=body.role)
    m.role = body.role
    db.commit()
    return {"ok": True}


@router.delete("/orgs/{org_id}/members/{user_id}")
def remove_member(org_id: uuid.UUID, user_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  p: Principal = Depends(require_user)):
    role = authorize(db, p, org_id, "viewer" if user_id == p.user_id else "admin", write=True)
    m = db.get(Membership, (org_id, user_id))
    if not m:
        raise HTTPException(404, "Not found")
    if m.role == "owner" and (role != "owner" and user_id != p.user_id or _owner_count(db, org_id) <= 1):
        raise HTTPException(400, "An organization needs at least one owner")
    audit(db, request, p, "member.remove", org_id, "user", user_id)
    db.delete(m)
    db.commit()
    return {"ok": True}


# ---- AI provider ----------------------------------------------------------------------
class AiIn(BaseModel):
    kind: str = Field(pattern="^(anthropic|ollama)$")
    model: str = Field(min_length=1, max_length=100)
    base_url: str = Field(default="", max_length=300)
    api_key: str = Field(default="", max_length=300)


@router.get("/orgs/{org_id}/ai-provider")
def get_ai(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    authorize(db, p, org_id)
    ap = db.get(AiProvider, org_id)
    org = db.get(Org, org_id)
    return {"configured": bool(ap) or bool(org and org.is_demo), "kind": ap.kind if ap else None,
            "model": ap.model if ap else None, "base_url": ap.base_url if ap else "",
            "has_key": bool(ap and ap.api_key_enc), "anthropic_models": list(ANTHROPIC_MODELS)}


@router.put("/orgs/{org_id}/ai-provider")
def put_ai(org_id: uuid.UUID, body: AiIn, request: Request, db: Session = Depends(get_db),
           p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "admin", write=True)
    ap = db.get(AiProvider, org_id) or AiProvider(org_id=org_id, kind=body.kind, model=body.model)
    if body.kind == "anthropic":
        if body.model not in ANTHROPIC_MODELS:
            raise HTTPException(422, f"Choose one of: {', '.join(ANTHROPIC_MODELS)}")
        if not body.api_key and not (ap.api_key_enc and ap.kind == "anthropic"):
            raise HTTPException(422, "An Anthropic API key is required")
        ap.base_url = ""
    else:
        if not body.base_url.startswith(("http://", "https://")):
            raise HTTPException(422, "Enter the Ollama URL, for example http://localhost:11434")
        ap.base_url = body.base_url.rstrip("/")
    if body.api_key:
        ap.api_key_enc = encrypt(body.api_key)
    elif body.kind == "ollama":
        ap.api_key_enc = ""
    ap.kind, ap.model, ap.updated_at = body.kind, body.model, datetime.now(UTC)
    db.merge(ap)
    audit(db, request, p, "ai.configure", org_id, "ai_provider", org_id, kind=body.kind, model=body.model)
    db.commit()
    return {"ok": True}


@router.delete("/orgs/{org_id}/ai-provider")
def delete_ai(org_id: uuid.UUID, request: Request, db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "admin", write=True)
    ap = db.get(AiProvider, org_id)
    if ap:
        db.delete(ap)
        audit(db, request, p, "ai.remove", org_id, "ai_provider", org_id)
        db.commit()
    return {"ok": True}


# ---- notifications -------------------------------------------------------------------
class ChannelIn(BaseModel):
    kind: str = Field(pattern="^(webhook|email)$")
    name: str = Field(default="", max_length=80)
    target: str = Field(min_length=3, max_length=500)


def _mask(kind: str, target: str) -> str:
    if kind == "email":
        return target
    return target[:30] + "…" if len(target) > 30 else target


@router.get("/orgs/{org_id}/notifications")
def list_channels(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "admin")
    rows = db.scalars(select(NotificationChannel).where(NotificationChannel.org_id == org_id))
    return [{"id": str(c.id), "kind": c.kind, "name": c.name, "target": _mask(c.kind, decrypt(c.target_enc))}
            for c in rows]


@router.post("/orgs/{org_id}/notifications", status_code=201)
def add_channel(org_id: uuid.UUID, body: ChannelIn, request: Request, db: Session = Depends(get_db),
                p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "admin", write=True)
    target = body.target.strip()
    if body.kind == "webhook":
        try:
            check_url(target, ("https",))
        except BlockedAddress as e:
            raise HTTPException(422, str(e)) from e
    elif "@" not in target:
        raise HTTPException(422, "Enter a valid email address")
    ch = NotificationChannel(org_id=org_id, kind=body.kind, name=body.name, target_enc=encrypt(target))
    db.add(ch)
    audit(db, request, p, "notification.add", org_id, "channel", ch.id, kind=body.kind)
    db.commit()
    return {"id": str(ch.id)}


@router.delete("/notifications/{channel_id}")
def delete_channel(channel_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                   p: Principal = Depends(require_user)):
    ch = load(db, NotificationChannel, channel_id, p, "admin", write=True)
    audit(db, request, p, "notification.remove", ch.org_id, "channel", ch.id)
    db.delete(ch)
    db.commit()
    return {"ok": True}


# ---- domain verification (required before DAST) ----------------------------------------
class DomainIn(BaseModel):
    domain: str = Field(max_length=253)


def dom_out(d: DomainVerification) -> dict:
    return {"id": str(d.id), "domain": d.domain, "verified_at": d.verified_at,
            "record_name": f"_jenavulntrac.{d.domain}", "record_value": f"jenavulntrac-verify={d.token}"}


@router.get("/orgs/{org_id}/domains")
def list_domains(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    authorize(db, p, org_id)
    return [dom_out(d) for d in db.scalars(select(DomainVerification).where(DomainVerification.org_id == org_id))]


@router.post("/orgs/{org_id}/domains", status_code=201)
def add_domain(org_id: uuid.UUID, body: DomainIn, request: Request, db: Session = Depends(get_db),
               p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "admin", write=True)
    try:
        domain = normalize_domain(body.domain)
    except ValueError as e:
        raise HTTPException(422, str(e)) from e
    existing = db.scalar(select(DomainVerification).where(DomainVerification.org_id == org_id,
                                                          DomainVerification.domain == domain))
    if existing:
        return dom_out(existing)
    d = DomainVerification(org_id=org_id, domain=domain, token=secrets.token_hex(16))
    db.add(d)
    audit(db, request, p, "domain.add", org_id, "domain", domain)
    db.commit()
    return dom_out(d)


def txt_records(name: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=8)
    except (dns.exception.DNSException, OSError):
        return []
    return [b"".join(r.strings).decode(errors="replace") for r in answers]


@router.post("/domains/{domain_id}/verify")
def verify_domain(domain_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  p: Principal = Depends(require_user)):
    d = load(db, DomainVerification, domain_id, p, "admin", write=True)
    expected = f"jenavulntrac-verify={d.token}"
    if expected not in txt_records(f"_jenavulntrac.{d.domain}"):
        raise HTTPException(400, f"TXT record not found yet. Add _jenavulntrac.{d.domain} with value {expected}. "
                                 "DNS changes can take a few minutes.")
    d.verified_at = datetime.now(UTC)
    audit(db, request, p, "domain.verified", d.org_id, "domain", d.domain)
    db.commit()
    return dom_out(d)


@router.delete("/domains/{domain_id}")
def delete_domain(domain_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                  p: Principal = Depends(require_user)):
    d = load(db, DomainVerification, domain_id, p, "admin", write=True)
    audit(db, request, p, "domain.remove", d.org_id, "domain", d.domain)
    db.delete(d)
    db.commit()
    return {"ok": True}


# ---- audit log -------------------------------------------------------------------------
@router.get("/orgs/{org_id}/audit-log")
def audit_log(org_id: uuid.UUID, before: int | None = None, limit: int = 100, db: Session = Depends(get_db),
              p: Principal = Depends(require_user)):
    authorize(db, p, org_id, "admin")
    q = select(AuditLog, User.email).outerjoin(User, User.id == AuditLog.actor_id).where(AuditLog.org_id == org_id)
    if before:
        q = q.where(AuditLog.id < before)
    rows = db.execute(q.order_by(AuditLog.id.desc()).limit(min(limit, 500))).all()
    return [{"id": a.id, "action": a.action, "actor": email, "target_type": a.target_type, "target_id": a.target_id,
             "ip": a.ip, "meta": a.meta, "created_at": a.created_at} for a, email in rows]


# ---- dashboard -------------------------------------------------------------------------
@router.get("/orgs/{org_id}/dashboard")
def dashboard(org_id: uuid.UUID, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    authorize(db, p, org_id)
    now = datetime.now(UTC)
    open_q = select(Finding).where(Finding.org_id == org_id, Finding.state.in_(OPEN))
    by_prio = dict(db.execute(select(Finding.priority, func.count()).where(
        Finding.org_id == org_id, Finding.state.in_(OPEN)).group_by(Finding.priority)).all())
    by_type = dict(db.execute(select(Finding.type, func.count()).where(
        Finding.org_id == org_id, Finding.state.in_(OPEN)).group_by(Finding.type)).all())
    overdue = db.scalar(select(func.count()).select_from(open_q.where(Finding.due_at < now).subquery())) or 0
    kev = db.scalar(select(func.count()).select_from(open_q.where(Finding.in_kev.is_(True)).subquery())) or 0
    fixed_90 = db.execute(select(Finding.first_seen_at, Finding.fixed_at).where(
        Finding.org_id == org_id, Finding.state == "fixed", Finding.fixed_at > now - timedelta(days=90))).all()
    mttr = (sum((f - s).total_seconds() for s, f in fixed_90) / len(fixed_90) / 86400) if fixed_90 else None

    start = (now - timedelta(days=29)).date()
    new_by_day = dict(db.execute(select(func.date(Finding.first_seen_at), func.count()).where(
        Finding.org_id == org_id, Finding.first_seen_at >= start).group_by(func.date(Finding.first_seen_at))).all())
    fixed_by_day = dict(db.execute(select(func.date(Finding.fixed_at), func.count()).where(
        Finding.org_id == org_id, Finding.fixed_at >= start).group_by(func.date(Finding.fixed_at))).all())
    trend = []
    for i in range(30):
        d = start + timedelta(days=i)
        trend.append({"date": d.isoformat(), "new": new_by_day.get(d, 0), "fixed": fixed_by_day.get(d, 0)})

    urgent = func.sum(case((Finding.priority.in_(["P0", "P1"]), 1), else_=0))
    top = db.execute(select(Project.id, Project.name, func.count(Finding.id), urgent)
                     .join(Finding, (Finding.project_id == Project.id) & Finding.state.in_(OPEN))
                     .where(Project.org_id == org_id).group_by(Project.id, Project.name)
                     .order_by(urgent.desc(), func.count(Finding.id).desc()).limit(5)).all()
    scans = db.execute(select(Scan, Project.name).join(Project, Project.id == Scan.project_id)
                       .where(Scan.org_id == org_id).order_by(Scan.created_at.desc()).limit(6)).all()
    noise = [s.stats.get("noise_reduction") for s, _ in scans if s.stats and s.stats.get("raw")]
    project_count = db.scalar(select(func.count()).select_from(Project).where(Project.org_id == org_id)) or 0
    return {
        "open_total": sum(by_prio.values()), "by_priority": by_prio, "by_type": by_type, "overdue": overdue,
        "in_kev": kev, "fixed_90d": len(fixed_90), "mttr_days": round(mttr, 1) if mttr is not None else None,
        "trend": trend, "projects": project_count,
        "top_projects": [{"id": str(i), "name": n, "open": c, "urgent": int(u or 0)} for i, n, c, u in top],
        "recent_scans": [{"id": str(s.id), "project": n, "project_id": str(s.project_id), "status": s.status,
                          "created_at": s.created_at, "stats": s.stats} for s, n in scans],
        "noise_reduction": round(sum(noise) / len(noise), 3) if noise else None,
    }


def role_at_least(role: str, needed: str) -> bool:
    return ROLE_RANK[role] >= ROLE_RANK[needed]
