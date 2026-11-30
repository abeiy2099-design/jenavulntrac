"""Request authentication, org-scoped authorization, rate limiting and audit logging.

Every handler that touches tenant data goes through `authorize()` or `load()`. That single path is
what the tenant-isolation tests exercise.
"""

import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, TypeVar

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import ApiToken, AuditLog, Membership, Org, User, UserSession
from .security import consteq, parse_api_token, sha256

ROLE_RANK = {"viewer": 0, "member": 1, "admin": 2, "owner": 3}
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
SESSION_IDLE = timedelta(days=7)


@dataclass
class Principal:
    user: User | None = None
    session: UserSession | None = None
    token: ApiToken | None = None

    @property
    def user_id(self) -> uuid.UUID | None:
        return self.user.id if self.user else None


def client_ip(request: Request) -> str:
    return request.client.host if request.client else ""


def get_principal(request: Request, db: Session = Depends(get_db)) -> Principal:
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        raw = auth[7:].strip()
        prefix = parse_api_token(raw)
        tok = db.scalar(select(ApiToken).where(ApiToken.prefix == prefix)) if prefix else None
        if not tok or not consteq(tok.token_hash, sha256(raw)) or tok.expires_at < datetime.now(UTC):
            raise HTTPException(401, "Invalid or expired API token")
        user = db.get(User, tok.user_id)
        if not user:
            raise HTTPException(401, "Invalid API token")
        if not tok.last_used_at or datetime.now(UTC) - tok.last_used_at > timedelta(minutes=5):
            tok.last_used_at = datetime.now(UTC)
            db.commit()
        return Principal(user=user, token=tok)

    sid = request.cookies.get(settings.cookie_name)
    if not sid:
        return Principal()
    sess = db.get(UserSession, sha256(sid))
    now = datetime.now(UTC)
    if not sess or sess.expires_at < now or now - sess.last_seen_at > SESSION_IDLE:
        return Principal()
    if request.method not in SAFE_METHODS:
        header = request.headers.get("x-csrf-token", "")
        if not header or not consteq(header, sess.csrf):
            raise HTTPException(403, "CSRF token missing or invalid")
    if now - sess.last_seen_at > timedelta(minutes=5):
        sess.last_seen_at = now
        db.commit()
    user = db.get(User, sess.user_id)
    return Principal(user=user, session=sess)


def require_user(p: Principal = Depends(get_principal)) -> Principal:
    if not p.user:
        raise HTTPException(401, "Sign in required")
    if p.session and not p.session.mfa_ok:
        raise HTTPException(401, "Two-factor verification required")
    return p


def require_session_user(p: Principal = Depends(require_user)) -> Principal:
    """Account-level actions (tokens, 2FA, delete account) are not allowed with API tokens."""
    if p.token:
        raise HTTPException(403, "Not allowed with an API token")
    return p


def authorize(db: Session, p: Principal, org_id: uuid.UUID, min_role: str = "viewer", write: bool = False) -> str:
    """Returns the caller's effective role in org_id or raises. Non-members get 404, never 403."""
    org = db.get(Org, org_id)
    if not org:
        raise HTTPException(404, "Not found")
    role = None
    if p.user and p.session and not p.session.mfa_ok:
        p = Principal()  # half-logged-in sessions get anonymous rights only
    if p.user:
        m = db.get(Membership, (org_id, p.user.id))
        role = m.role if m else None
        if p.token:
            if p.token.org_id != org_id:
                role = None
            elif role and "write" not in p.token.scopes:
                role = "viewer"
    if role is None and org.is_demo and min_role == "viewer" and not write:
        role = "viewer"  # public read-only demo
    if role is None:
        raise HTTPException(404, "Not found")
    if ROLE_RANK[role] < ROLE_RANK[min_role]:
        raise HTTPException(403, f"Requires {min_role} role")
    if org.is_demo and write and not (p.user and p.user.is_admin):
        raise HTTPException(403, "The demo organization is read-only")
    return role


T = TypeVar("T")


def load(db: Session, model: type[T], obj_id: uuid.UUID, p: Principal, min_role: str = "viewer",
         write: bool = False) -> T:
    obj = db.get(model, obj_id)
    if obj is None:
        raise HTTPException(404, "Not found")
    authorize(db, p, obj.org_id, min_role, write)  # type: ignore[attr-defined]
    return obj


def audit(db: Session, request: Request | None, p: Principal | None, action: str, org_id: uuid.UUID | None = None,
          target_type: str = "", target_id: Any = "", **meta: Any) -> None:
    db.add(AuditLog(org_id=org_id, actor_id=p.user_id if p else None, action=action, target_type=target_type,
                    target_id=str(target_id), ip=client_ip(request) if request else "", meta=meta))


class RateLimiter:
    """In-process sliding window. shortcut: per API process only; move to the proxy or Postgres if you
    run more than one api replica."""

    def __init__(self) -> None:
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int, window_s: int) -> None:
        now = time.monotonic()
        q = self.hits[key]
        while q and q[0] <= now - window_s:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Too many requests. Try again later.")
        q.append(now)

    def reset(self) -> None:
        self.hits.clear()


limiter = RateLimiter()
