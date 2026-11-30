"""Tenant isolation: a user from another organization must get 404 on every object route.

`test_every_route_is_covered` fails when someone adds a route with an id parameter and forgets to list it here.
"""

import re

import pytest
from fastapi.routing import APIRoute

from jenavulntrac.main import app
from jenavulntrac.models import Finding, FindingEvent, NotificationChannel

from .conftest import signup

# (method, path template, body) - placeholders filled from Alice's objects
ROUTES = [
    ("GET", "/orgs/{org}", None), ("PATCH", "/orgs/{org}", {"name": "pwn"}), ("DELETE", "/orgs/{org}", None),
    ("GET", "/orgs/{org}/members", None), ("POST", "/orgs/{org}/members", {"email": "x@y.zz", "role": "viewer"}),
    ("PATCH", "/orgs/{org}/members/{user}", {"role": "viewer"}), ("DELETE", "/orgs/{org}/members/{user}", None),
    ("GET", "/orgs/{org}/ai-provider", None), ("PUT", "/orgs/{org}/ai-provider",
                                               {"kind": "ollama", "model": "m", "base_url": "http://x"}),
    ("DELETE", "/orgs/{org}/ai-provider", None),
    ("GET", "/orgs/{org}/notifications", None),
    ("POST", "/orgs/{org}/notifications", {"kind": "email", "target": "a@b.cc"}),
    ("DELETE", "/notifications/{channel}", None),
    ("GET", "/orgs/{org}/domains", None), ("POST", "/orgs/{org}/domains", {"domain": "example.org"}),
    ("POST", "/domains/{domain}/verify", None), ("DELETE", "/domains/{domain}", None),
    ("GET", "/orgs/{org}/audit-log", None), ("GET", "/orgs/{org}/dashboard", None),
    ("GET", "/orgs/{org}/projects", None), ("POST", "/orgs/{org}/projects", {"name": "pwn"}),
    ("GET", "/orgs/{org}/findings", None),
    ("GET", "/projects/{project}", None), ("PATCH", "/projects/{project}", {"name": "pwn"}),
    ("DELETE", "/projects/{project}", None),
    ("POST", "/projects/{project}/targets", {"kind": "image", "ref": "nginx:1"}),
    ("PATCH", "/targets/{target}", {"schedule": "daily"}), ("DELETE", "/targets/{target}", None),
    ("POST", "/targets/{target}/scans", None),
    ("POST", "/projects/{project}/upload", "FILE"), ("POST", "/projects/{project}/imports", "IMPORT"),
    ("GET", "/projects/{project}/scans", None), ("GET", "/scans/{scan}", None), ("GET", "/scans/{scan}/sbom", None),
    ("GET", "/projects/{project}/sbom", None),
    ("GET", "/projects/{project}/ignore-rules", None),
    ("POST", "/projects/{project}/ignore-rules", {"rule_id": "x", "reason": "pwned"}),
    ("DELETE", "/ignore-rules/{rule}", None),
    ("GET", "/projects/{project}/findings", None), ("GET", "/projects/{project}/upgrades", None),
    ("GET", "/findings/{finding}", None), ("PATCH", "/findings/{finding}", {"state": "fixed", "reason": "pwned"}),
    ("POST", "/findings/bulk", "BULK"), ("POST", "/findings/{finding}/comments", {"body": "hi"}),
    ("POST", "/findings/{finding}/ai/explain", None), ("GET", "/projects/{project}/export", None),
]
NOT_OBJECT_SCOPED = {"/me/tokens/{token_id}"}  # owner-checked separately (test_auth)


@pytest.fixture(scope="module")
def world():
    a, b = signup(), signup()
    org = a.org_id
    project = a.post(f"/api/v1/orgs/{org}/projects", json={"name": "secret project"}).json()["id"]
    target = a.post(f"/api/v1/projects/{project}/targets", json={"kind": "image", "ref": "alpine:3"}).json()["id"]
    sarif = (b'{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"t"}},"results":[{"ruleId":"r1",'
             b'"message":{"text":"m"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"}}}]}]}]}')
    scan = a.post(f"/api/v1/projects/{project}/imports", data={"format": "sarif"},
                  files={"file": ("r.sarif", sarif)}).json()["id"]
    finding = a.get(f"/api/v1/projects/{project}/findings").json()["items"][0]["id"]
    rule = a.post(f"/api/v1/projects/{project}/ignore-rules", json={"rule_id": "zzz", "reason": "test"}).json()["id"]
    domain = a.post(f"/api/v1/orgs/{org}/domains", json={"domain": "alice-example.com"}).json()["id"]
    channel = a.post(f"/api/v1/orgs/{org}/notifications", json={"kind": "email", "target": "a@b.cc"}).json()["id"]
    ids = {"org": org, "project": project, "target": target, "scan": scan, "finding": finding, "rule": rule,
           "domain": domain, "channel": channel, "user": a.me["user"]["id"]}
    return a, b, ids


def call(client, method, path, body, ids):
    url = "/api/v1" + path.format(**ids)
    if body == "FILE":
        return client.request(method, url, files={"file": ("x.zip", b"PK")})
    if body == "IMPORT":
        return client.request(method, url, data={"format": "sarif"}, files={"file": ("x", b"{}")})
    if body == "BULK":
        return client.request(method, url, json={"ids": [ids["finding"]], "state": "fixed", "reason": "pwned"})
    return client.request(method, url, json=body) if body is not None else client.request(method, url)


@pytest.mark.parametrize("method,path,body", ROUTES, ids=[f"{m} {p}" for m, p, _ in ROUTES])
def test_other_org_gets_404(world, method, path, body):
    a, b, ids = world
    r = call(b, method, path, body, ids)
    assert r.status_code == 404, f"{method} {path} -> {r.status_code} {r.text[:200]}"


@pytest.mark.parametrize("method,path,body", [r for r in ROUTES if r[0] == "GET"],
                         ids=[f"anon {m} {p}" for m, p, _ in ROUTES if m == "GET"])
def test_anonymous_gets_401_or_404(world, anon, method, path, body):
    _, _, ids = world
    r = call(anon, method, path, body, ids)
    assert r.status_code in (401, 404)


def test_owner_still_has_access(world):
    a, _, ids = world
    assert a.get(f"/api/v1/findings/{ids['finding']}").status_code == 200


def test_every_route_is_covered():
    covered = {re.sub(r"\{[^}]+\}", "{}", p) for _, p, _ in ROUTES}
    missing = []
    for r in app.routes:
        if isinstance(r, APIRoute) and "{" in r.path:
            path = r.path.removeprefix("/api/v1")
            if path in NOT_OBJECT_SCOPED:
                continue
            if re.sub(r"\{[^}]+\}", "{}", path) not in covered:
                missing.append(path)
    assert not missing, f"add these routes to ROUTES in test_isolation.py: {missing}"


def test_viewer_cannot_write(world, db):
    a, _, ids = world
    v = signup()
    a.post(f"/api/v1/orgs/{ids['org']}/members", json={"email": v.me["user"]["email"], "role": "viewer"})
    assert v.get(f"/api/v1/projects/{ids['project']}").status_code == 200
    r = v.patch(f"/api/v1/findings/{ids['finding']}", json={"state": "fixed", "reason": "nope"})
    assert r.status_code == 403
    assert v.post(f"/api/v1/orgs/{ids['org']}/projects", json={"name": "x"}).status_code == 403


def test_models_have_org_id():
    for model in (Finding, FindingEvent, NotificationChannel):
        assert "org_id" in model.__table__.columns
