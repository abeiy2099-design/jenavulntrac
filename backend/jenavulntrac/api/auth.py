import base64
import hashlib
import re
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from ..config import settings
from ..db import get_db
from ..deps import Principal, audit, authorize, client_ip, get_principal, limiter, require_session_user
from ..mailer import send_mail
from ..models import ApiToken, EmailToken, Membership, Org, RecoveryCode, User, UserSession
from ..security import (
    decrypt,
    encrypt,
    hash_password,
    new_api_token,
    new_recovery_codes,
    new_totp_secret,
    random_token,
    sha256,
    totp_uri,
    verify_password,
    verify_totp,
)

router = APIRouter(prefix="/auth", tags=["auth"])
SESSION_TTL = timedelta(days=30)
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")


class RegisterIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(min_length=12, max_length=128)
    name: str = Field(default="", max_length=120)


class LoginIn(BaseModel):
    email: str = Field(max_length=320)
    password: str = Field(max_length=128)


class CodeIn(BaseModel):
    code: str = Field(max_length=32)


class TokenIn(BaseModel):
    token: str = Field(max_length=200)


class EmailIn(BaseModel):
    email: str = Field(max_length=320)


class ResetIn(BaseModel):
    token: str = Field(max_length=200)
    password: str = Field(min_length=12, max_length=128)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(min_length=12, max_length=128)


def _slugify(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:40] or "org"
    return f"{s}-{secrets.token_hex(3)}"


def create_user_with_org(db: Session, email: str, name: str, password: str | None, verified: bool) -> User:
    user = User(email=email, name=name or email.split("@")[0], email_verified=verified,
                password_hash=hash_password(password) if password else None)
    db.add(user)
    db.flush()
    org = Org(name=f"{user.name}'s workspace", slug=_slugify(user.name))
    db.add(org)
    db.flush()
    db.add(Membership(org_id=org.id, user_id=user.id, role="owner"))
    return user


def _start_session(db: Session, request: Request, response: Response, user: User) -> UserSession:
    sid = random_token()
    sess = UserSession(id_hash=sha256(sid), user_id=user.id, csrf=random_token(24), mfa_ok=not user.totp_enabled,
                       expires_at=datetime.now(UTC) + SESSION_TTL, ip=client_ip(request),
                       user_agent=request.headers.get("user-agent", "")[:300])
    db.add(sess)
    response.set_cookie(settings.cookie_name, sid, max_age=int(SESSION_TTL.total_seconds()), httponly=True,
                        secure=settings.cookie_secure, samesite="lax", path="/")
    return sess


def _email_token(db: Session, user: User, kind: str, ttl: timedelta) -> str:
    raw = random_token()
    db.add(EmailToken(user_id=user.id, kind=kind, token_hash=sha256(raw), expires_at=datetime.now(UTC) + ttl))
    return raw


def _send_verification(db: Session, user: User) -> None:
    raw = _email_token(db, user, "verify", timedelta(days=2))
    send_mail(user.email, "Confirm your JenaVulnTrac email",
              f"Hi {user.name},\n\nConfirm your email by opening this link:\n"
              f"{settings.public_url}/verify-email?token={raw}\n\nIf you didn't sign up, ignore this email.")


def _use_email_token(db: Session, raw: str, kind: str) -> User:
    tok = db.scalar(select(EmailToken).where(EmailToken.token_hash == sha256(raw), EmailToken.kind == kind))
    if not tok or tok.used_at or tok.expires_at < datetime.now(UTC):
        raise HTTPException(400, "This link is invalid or has expired")
    tok.used_at = datetime.now(UTC)
    user = db.get(User, tok.user_id)
    if not user:
        raise HTTPException(400, "This link is invalid or has expired")
    return user


def me_payload(db: Session, p: Principal) -> dict:
    u = p.user
    if not u:
        return {"user": None, "mfa_required": False, "csrf": None, "orgs": []}
    rows = db.execute(select(Org, Membership.role).join(Membership, Membership.org_id == Org.id)
                      .where(Membership.user_id == u.id).order_by(Org.created_at)).all()
    return {
        "user": {"id": str(u.id), "email": u.email, "name": u.name, "email_verified": u.email_verified,
                 "totp_enabled": u.totp_enabled, "is_admin": u.is_admin, "has_password": bool(u.password_hash),
                 "github_linked": bool(u.github_id)},
        "mfa_required": bool(p.session and not p.session.mfa_ok),
        "csrf": p.session.csrf if p.session else None,
        "orgs": [{"id": str(o.id), "name": o.name, "slug": o.slug, "role": r, "is_demo": o.is_demo} for o, r in rows],
    }


@router.get("/me")
def me(db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    out = me_payload(db, p)
    demo = db.scalar(select(Org).where(Org.is_demo.is_(True)))
    out["demo_org_id"] = str(demo.id) if demo else None
    out["config"] = {"github_login": bool(settings.github_client_id), "signup": settings.allow_signup,
                     "demo_mode": settings.demo_mode, "dast": bool(settings.zap_api_url)}
    return out


@router.post("/register", status_code=201)
def register(body: RegisterIn, request: Request, response: Response, db: Session = Depends(get_db)):
    if not settings.allow_signup:
        raise HTTPException(403, "Sign-up is disabled on this instance")
    limiter.check(f"register:{client_ip(request)}", 5, 3600)
    email = body.email.strip().lower()
    if not EMAIL_RE.match(email):
        raise HTTPException(422, "Enter a valid email address")
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(409, "An account with this email already exists")
    user = create_user_with_org(db, email, body.name.strip(), body.password, verified=False)
    _send_verification(db, user)
    sess = _start_session(db, request, response, user)
    audit(db, request, Principal(user=user), "user.register", target_type="user", target_id=user.id)
    db.commit()
    return me_payload(db, Principal(user=user, session=sess))


@router.post("/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    limiter.check(f"login-ip:{client_ip(request)}", 20, 300)
    limiter.check(f"login-email:{email}", 10, 300)
    user = db.scalar(select(User).where(User.email == email))
    if not verify_password(body.password, user.password_hash if user else None) or not user:
        audit(db, request, None, "user.login_failed", email=email)
        db.commit()
        raise HTTPException(401, "Email or password is incorrect")
    sess = _start_session(db, request, response, user)
    audit(db, request, Principal(user=user), "user.login", target_type="user", target_id=user.id)
    db.commit()
    return me_payload(db, Principal(user=user, session=sess))


@router.post("/mfa")
def mfa(body: CodeIn, request: Request, db: Session = Depends(get_db), p: Principal = Depends(get_principal)):
    if not p.session or not p.user:
        raise HTTPException(401, "Sign in first")
    limiter.check(f"mfa:{p.user.id}", 10, 300)
    user = p.user
    ok = bool(user.totp_secret_enc) and verify_totp(decrypt(user.totp_secret_enc or ""), body.code)
    if not ok:
        rc = db.scalar(select(RecoveryCode).where(RecoveryCode.user_id == user.id,
                                                  RecoveryCode.code_hash == sha256(body.code.strip().lower()),
                                                  RecoveryCode.used_at.is_(None)))
        if rc:
            rc.used_at = datetime.now(UTC)
            ok = True
    if not ok:
        raise HTTPException(401, "That code didn't work")
    p.session.mfa_ok = True
    audit(db, request, p, "user.mfa_passed", target_type="user", target_id=user.id)
    db.commit()
    return me_payload(db, p)


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           p: Principal = Depends(get_principal)):
    if p.session:
        db.delete(p.session)
        db.commit()
    response.delete_cookie(settings.cookie_name, path="/", secure=settings.cookie_secure, httponly=True,
                           samesite="lax")
    return {"ok": True}


@router.post("/verify-email")
def verify_email(body: TokenIn, db: Session = Depends(get_db)):
    user = _use_email_token(db, body.token, "verify")
    user.email_verified = True
    db.commit()
    return {"ok": True}


@router.post("/resend-verification")
def resend_verification(request: Request, db: Session = Depends(get_db),
                        p: Principal = Depends(require_session_user)):
    limiter.check(f"verify:{p.user_id}", 3, 3600)
    if p.user and not p.user.email_verified:
        _send_verification(db, p.user)
        db.commit()
    return {"ok": True}


@router.post("/password/forgot")
def forgot(body: EmailIn, request: Request, db: Session = Depends(get_db)):
    limiter.check(f"forgot:{client_ip(request)}", 5, 3600)
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    if user:
        raw = _email_token(db, user, "reset", timedelta(hours=1))
        send_mail(user.email, "Reset your JenaVulnTrac password",
                  f"Hi {user.name},\n\nReset your password here (valid for 1 hour):\n"
                  f"{settings.public_url}/reset-password?token={raw}\n\nIf you didn't ask for this, ignore it.")
        audit(db, request, None, "user.password_reset_requested", target_type="user", target_id=user.id)
        db.commit()
    return {"ok": True}  # same answer either way, so emails can't be enumerated


@router.post("/password/reset")
def reset(body: ResetIn, request: Request, db: Session = Depends(get_db)):
    user = _use_email_token(db, body.token, "reset")
    user.password_hash = hash_password(body.password)
    user.email_verified = True
    db.execute(delete(UserSession).where(UserSession.user_id == user.id))
    audit(db, request, Principal(user=user), "user.password_reset", target_type="user", target_id=user.id)
    db.commit()
    return {"ok": True}


@router.post("/password/change")
def change_password(body: ChangePasswordIn, request: Request, db: Session = Depends(get_db),
                    p: Principal = Depends(require_session_user)):
    user = p.user
    assert user and p.session
    if user.password_hash and not verify_password(body.current_password, user.password_hash):
        raise HTTPException(400, "Current password is incorrect")
    user.password_hash = hash_password(body.new_password)
    db.execute(delete(UserSession).where(UserSession.user_id == user.id, UserSession.id_hash != p.session.id_hash))
    audit(db, request, p, "user.password_changed", target_type="user", target_id=user.id)
    db.commit()
    return {"ok": True}


# ---- TOTP two-factor -------------------------------------------------------------------
@router.post("/totp/setup")
def totp_setup(db: Session = Depends(get_db), p: Principal = Depends(require_session_user)):
    user = p.user
    assert user
    if user.totp_enabled:
        raise HTTPException(400, "Two-factor is already on")
    secret = new_totp_secret()
    user.totp_secret_enc = encrypt(secret)
    db.commit()
    return {"secret": secret, "uri": totp_uri(secret, user.email)}


@router.post("/totp/enable")
def totp_enable(body: CodeIn, request: Request, db: Session = Depends(get_db),
                p: Principal = Depends(require_session_user)):
    user = p.user
    assert user
    if not user.totp_secret_enc or not verify_totp(decrypt(user.totp_secret_enc), body.code):
        raise HTTPException(400, "That code didn't work. Check your authenticator app's clock.")
    user.totp_enabled = True
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    codes = new_recovery_codes()
    for c in codes:
        db.add(RecoveryCode(user_id=user.id, code_hash=sha256(c)))
    audit(db, request, p, "user.totp_enabled", target_type="user", target_id=user.id)
    db.commit()
    return {"recovery_codes": codes}


@router.post("/totp/disable")
def totp_disable(body: CodeIn, request: Request, db: Session = Depends(get_db),
                 p: Principal = Depends(require_session_user)):
    user = p.user
    assert user
    if not user.totp_enabled or not verify_totp(decrypt(user.totp_secret_enc or ""), body.code):
        raise HTTPException(400, "That code didn't work")
    user.totp_enabled = False
    user.totp_secret_enc = None
    db.execute(delete(RecoveryCode).where(RecoveryCode.user_id == user.id))
    audit(db, request, p, "user.totp_disabled", target_type="user", target_id=user.id)
    db.commit()
    return {"ok": True}


# ---- GitHub OAuth (state + PKCE) -------------------------------------------------------
@router.get("/github/start")
def github_start():
    if not settings.github_client_id:
        raise HTTPException(404, "GitHub login is not configured")
    state, verifier = random_token(), random_token(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    qs = urlencode({"client_id": settings.github_client_id, "redirect_uri": f"{settings.public_url}/api/v1/auth/github/callback",
                    "scope": "read:user user:email", "state": state, "code_challenge": challenge,
                    "code_challenge_method": "S256"})
    resp = RedirectResponse(f"https://github.com/login/oauth/authorize?{qs}")
    resp.set_cookie("jvt_oauth", f"{state}.{verifier}", max_age=600, httponly=True, secure=settings.cookie_secure,
                    samesite="lax", path="/api/v1/auth/github")
    return resp


@router.get("/github/callback")
def github_callback(code: str, state: str, request: Request, db: Session = Depends(get_db)):
    saved = request.cookies.get("jvt_oauth", "")
    saved_state, _, verifier = saved.partition(".")
    if not saved_state or not secrets.compare_digest(saved_state, state):
        raise HTTPException(400, "Login session expired. Try again.")
    try:
        tok = httpx.post("https://github.com/login/oauth/access_token", headers={"Accept": "application/json"},
                         data={"client_id": settings.github_client_id, "client_secret": settings.github_client_secret,
                               "code": code, "code_verifier": verifier}, timeout=15).json()
        access = tok.get("access_token")
        if not access:
            raise HTTPException(400, "GitHub login failed")
        h = {"Authorization": f"Bearer {access}", "Accept": "application/vnd.github+json"}
        gh_user = httpx.get("https://api.github.com/user", headers=h, timeout=15).json()
        emails = httpx.get("https://api.github.com/user/emails", headers=h, timeout=15).json()
    except httpx.HTTPError as e:
        raise HTTPException(502, "Could not reach GitHub") from e
    primary = next((e["email"].lower() for e in emails if e.get("primary") and e.get("verified")), None)
    if not primary:
        raise HTTPException(400, "Your GitHub account needs a verified primary email")
    user = db.scalar(select(User).where(User.github_id == gh_user["id"]))
    if not user:
        user = db.scalar(select(User).where(User.email == primary))
        if user and not user.email_verified:
            raise HTTPException(409, "Confirm your email first, then link GitHub from Settings")
        if user:
            user.github_id = gh_user["id"]
        else:
            if not settings.allow_signup:
                raise HTTPException(403, "Sign-up is disabled on this instance")
            user = create_user_with_org(db, primary, gh_user.get("name") or gh_user.get("login", ""), None, True)
            user.github_id = gh_user["id"]
    resp = RedirectResponse(f"{settings.public_url}/app")
    _start_session(db, request, resp, user)
    resp.delete_cookie("jvt_oauth", path="/api/v1/auth/github")
    audit(db, request, Principal(user=user), "user.login_github", target_type="user", target_id=user.id)
    db.commit()
    return resp


# ---- API tokens --------------------------------------------------------------------------
tokens = APIRouter(prefix="/me/tokens", tags=["tokens"])


class TokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    org_id: uuid.UUID
    write: bool = True
    days: int = Field(default=90, ge=1, le=365)


@tokens.get("")
def list_tokens(db: Session = Depends(get_db), p: Principal = Depends(require_session_user)):
    rows = db.scalars(select(ApiToken).where(ApiToken.user_id == p.user_id).order_by(ApiToken.created_at.desc()))
    return [{"id": str(t.id), "name": t.name, "prefix": t.prefix, "org_id": str(t.org_id), "scopes": t.scopes,
             "expires_at": t.expires_at, "last_used_at": t.last_used_at, "created_at": t.created_at} for t in rows]


@tokens.post("", status_code=201)
def create_token(body: TokenCreate, request: Request, db: Session = Depends(get_db),
                 p: Principal = Depends(require_session_user)):
    org_id = body.org_id
    role = authorize(db, p, org_id, "viewer")
    full, prefix, h = new_api_token()
    scopes = ["read", "write"] if body.write and role != "viewer" else ["read"]
    t = ApiToken(user_id=p.user_id, org_id=org_id, name=body.name, prefix=prefix, token_hash=h, scopes=scopes,
                 expires_at=datetime.now(UTC) + timedelta(days=body.days))
    db.add(t)
    audit(db, request, p, "token.create", org_id, "token", prefix, scopes=scopes)
    db.commit()
    return {"id": str(t.id), "token": full, "prefix": prefix, "scopes": scopes, "expires_at": t.expires_at}


@tokens.delete("/{token_id}")
def delete_token(token_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                 p: Principal = Depends(require_session_user)):
    t = db.get(ApiToken, token_id)
    if not t or t.user_id != p.user_id:
        raise HTTPException(404, "Not found")
    audit(db, request, p, "token.revoke", t.org_id, "token", t.prefix)
    db.delete(t)
    db.commit()
    return {"ok": True}
