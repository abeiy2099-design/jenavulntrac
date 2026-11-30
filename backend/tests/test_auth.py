import pyotp
from fastapi.testclient import TestClient
from sqlalchemy import select

from jenavulntrac import mailer
from jenavulntrac.api import auth as auth_api
from jenavulntrac.main import app
from jenavulntrac.models import User

from .conftest import PASSWORD, signup


def test_register_creates_workspace_and_session(alice):
    r = alice.get("/api/v1/auth/me").json()
    assert r["user"]["email"] == alice.me["user"]["email"]
    assert len(r["orgs"]) == 1 and r["orgs"][0]["role"] == "owner"
    assert r["csrf"]


def test_duplicate_email_and_weak_password(alice, anon):
    r = anon.post("/api/v1/auth/register", json={"email": alice.me["user"]["email"], "password": PASSWORD})
    assert r.status_code == 409
    r = anon.post("/api/v1/auth/register", json={"email": "x@example.com", "password": "short"})
    assert r.status_code == 422


def test_login_logout(alice):
    email = alice.me["user"]["email"]
    c = TestClient(app)
    assert c.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password!"}).status_code == 401
    r = c.post("/api/v1/auth/login", json={"email": email, "password": PASSWORD})
    assert r.status_code == 200
    c.headers["X-CSRF-Token"] = r.json()["csrf"]
    assert c.get("/api/v1/auth/me").json()["user"]["email"] == email
    c.post("/api/v1/auth/logout")
    assert c.get("/api/v1/auth/me").json()["user"] is None


def test_unknown_email_gets_same_error(anon):
    r = anon.post("/api/v1/auth/login", json={"email": "nobody@example.com", "password": PASSWORD})
    assert r.status_code == 401 and r.json()["detail"] == "Email or password is incorrect"


def test_csrf_required_for_cookie_writes(alice):
    org = alice.org_id
    del alice.c.headers["X-CSRF-Token"]
    assert alice.post(f"/api/v1/orgs/{org}/projects", json={"name": "x"}).status_code == 403
    alice.c.headers["X-CSRF-Token"] = "wrong"
    assert alice.post(f"/api/v1/orgs/{org}/projects", json={"name": "x"}).status_code == 403


def test_login_rate_limit(anon):
    for _ in range(10):
        anon.post("/api/v1/auth/login", json={"email": "target@example.com", "password": "wrong-password!"})
    r = anon.post("/api/v1/auth/login", json={"email": "target@example.com", "password": "wrong-password!"})
    assert r.status_code == 429


def test_totp_flow():
    a = signup()
    setup = a.post("/api/v1/auth/totp/setup").json()
    totp = pyotp.TOTP(setup["secret"])
    assert a.post("/api/v1/auth/totp/enable", json={"code": "000000"}).status_code == 400
    codes = a.post("/api/v1/auth/totp/enable", json={"code": totp.now()}).json()["recovery_codes"]
    assert len(codes) == 10

    c = TestClient(app)
    r = c.post("/api/v1/auth/login", json={"email": a.me["user"]["email"], "password": PASSWORD}).json()
    assert r["mfa_required"] is True
    c.headers["X-CSRF-Token"] = r["csrf"]
    # half-logged-in session can't read data
    assert c.get(f"/api/v1/orgs/{a.org_id}/projects").status_code == 404
    assert c.post("/api/v1/auth/mfa", json={"code": "123456"}).status_code == 401
    assert c.post("/api/v1/auth/mfa", json={"code": codes[0]}).json()["mfa_required"] is False
    assert c.get(f"/api/v1/orgs/{a.org_id}/projects").status_code == 200

    # a recovery code works once
    c2 = TestClient(app)
    r = c2.post("/api/v1/auth/login", json={"email": a.me["user"]["email"], "password": PASSWORD}).json()
    c2.headers["X-CSRF-Token"] = r["csrf"]
    assert c2.post("/api/v1/auth/mfa", json={"code": codes[0]}).status_code == 401


def test_password_reset(monkeypatch, db):
    sent = []
    monkeypatch.setattr(auth_api, "send_mail", lambda to, subj, text: sent.append(text))
    monkeypatch.setattr(mailer, "send_mail", lambda to, subj, text: sent.append(text))
    a = signup()
    email = a.me["user"]["email"]
    anon = TestClient(app)
    assert anon.post("/api/v1/auth/password/forgot", json={"email": email}).status_code == 200
    assert anon.post("/api/v1/auth/password/forgot", json={"email": "ghost@example.com"}).status_code == 200
    token = sent[-1].split("token=")[1].split()[0]
    new_pw = "a-brand-new-password"
    assert anon.post("/api/v1/auth/password/reset", json={"token": token, "password": new_pw}).status_code == 200
    assert anon.post("/api/v1/auth/password/reset", json={"token": token, "password": new_pw}).status_code == 400
    # old sessions are revoked
    assert a.get("/api/v1/auth/me").json()["user"] is None
    assert anon.post("/api/v1/auth/login", json={"email": email, "password": new_pw}).status_code == 200


def test_api_tokens(alice, anon):
    r = alice.post("/api/v1/me/tokens", json={"name": "ci", "org_id": alice.org_id, "write": True})
    assert r.status_code == 201
    tok = r.json()["token"]
    assert tok.startswith("jvt_")
    h = {"Authorization": f"Bearer {tok}"}
    assert anon.get(f"/api/v1/orgs/{alice.org_id}/projects", headers=h).status_code == 200
    # token can write without CSRF (no cookies involved)
    assert anon.post(f"/api/v1/orgs/{alice.org_id}/projects", json={"name": "ci"}, headers=h).status_code == 201
    # but can't manage tokens or the account
    assert anon.get("/api/v1/me/tokens", headers=h).status_code == 403
    tid = r.json()["id"]
    alice.delete(f"/api/v1/me/tokens/{tid}")
    assert anon.get(f"/api/v1/orgs/{alice.org_id}/projects", headers=h).status_code == 401
    assert anon.get(f"/api/v1/orgs/{alice.org_id}/projects",
                    headers={"Authorization": "Bearer jvt_deadbeef_nope"}).status_code == 401


def test_read_only_token(alice, anon):
    tok = alice.post("/api/v1/me/tokens", json={"name": "ro", "org_id": alice.org_id, "write": False}).json()["token"]
    h = {"Authorization": f"Bearer {tok}"}
    assert anon.post(f"/api/v1/orgs/{alice.org_id}/projects", json={"name": "x"}, headers=h).status_code == 403


def test_export_and_delete_account(alice, db):
    data = alice.get("/api/v1/me/export").json()
    assert data["account"]["email"] == alice.me["user"]["email"]
    assert alice.request("DELETE", "/api/v1/me", json={"password": "nope", "confirm": "DELETE"}).status_code == 400
    assert alice.request("DELETE", "/api/v1/me", json={"password": PASSWORD, "confirm": "DELETE"}).status_code == 200
    assert db.scalar(select(User).where(User.email == alice.me["user"]["email"])) is None
