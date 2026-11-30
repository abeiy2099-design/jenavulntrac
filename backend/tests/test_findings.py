import csv
import io
import json
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

from jenavulntrac.models import Org, Scan, VulnIntel
from jenavulntrac.normalized import NormalizedFinding
from jenavulntrac.risk.ingest import ingest
from jenavulntrac.scanners.ecosystems import version_key
from jenavulntrac.scanners.engines import parse_osv, parse_trivy_vulns

FX = Path(__file__).parent / "fixtures"


def jvt_upload(api, project, findings, label="ci"):
    payload = json.dumps({"findings": [f.model_dump() if hasattr(f, "model_dump") else f for f in findings]})
    r = api.post(f"/api/v1/projects/{project}/imports", data={"format": "jvt", "label": label},
                 files={"file": ("jvt.json", payload.encode())})
    assert r.status_code == 201, r.text
    return r.json()


def new_project(api, **kw):
    return api.post(f"/api/v1/orgs/{api.org_id}/projects", json={"name": "app", **kw}).json()["id"]


def sast(code: str, line: int = 5, rule: str = "rule-a", sev: str = "high"):
    return NormalizedFinding(type="sast", engine="opengrep", rule_id=rule, title=f"Issue {code}", severity=sev,
                             cwe=["CWE-89"], location={"file": "app.py", "start_line": line},
                             evidence={"snippet": code})


def test_dedup_across_scans_and_auto_close(alice):
    p = new_project(alice)
    s1 = jvt_upload(alice, p, [sast("a()"), sast("b()"), sast("c()")])
    assert s1["stats"]["new"] == 3
    # same issues, lines moved: nothing new
    s2 = jvt_upload(alice, p, [sast("a()", 50), sast("b()", 60), sast("c()", 70)])
    assert s2["stats"]["new"] == 0 and s2["stats"]["fixed"] == 0
    # c() was fixed in the code
    s3 = jvt_upload(alice, p, [sast("a()"), sast("b()")])
    assert s3["stats"]["fixed"] == 1
    items = alice.get(f"/api/v1/projects/{p}/findings").json()["items"]
    assert len(items) == 2
    fixed = alice.get(f"/api/v1/projects/{p}/findings", params={"state": "fixed"}).json()["items"]
    assert [f["title"] for f in fixed] == ["Issue c()"]
    # it comes back: reopened with history
    s4 = jvt_upload(alice, p, [sast("a()"), sast("b()"), sast("c()")])
    assert s4["stats"]["reopened"] == 1
    detail = alice.get(f"/api/v1/findings/{fixed[0]['id']}").json()
    assert [e["to"] for e in detail["events"]] == ["fixed", "open"]


def test_imports_never_auto_close(alice):
    p = new_project(alice)
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": [
        {"ruleId": "r", "message": {"text": "m"}, "locations": [{"physicalLocation": {"artifactLocation":
                                                                                      {"uri": "a.py"}}}]}]}]}
    alice.post(f"/api/v1/projects/{p}/imports", data={"format": "sarif"},
               files={"file": ("a.sarif", json.dumps(sarif).encode())})
    empty = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "x"}}, "results": []}]}
    r = alice.post(f"/api/v1/projects/{p}/imports", data={"format": "sarif"},
                   files={"file": ("b.sarif", json.dumps(empty).encode())}).json()
    assert r["stats"]["fixed"] == 0


def test_kev_and_exposure_drive_priority(alice, db):
    db.merge(VulnIntel(vuln_id="CVE-2021-23337", in_kev=True, kev_ransomware=False))
    db.commit()
    findings = parse_osv(json.loads((FX / "osv.json").read_text()), "/opt/jvt/examples/vulnerable-app")
    exposed = new_project(alice, internet_facing=True)
    jvt_upload(alice, exposed, findings)
    items = alice.get(f"/api/v1/projects/{exposed}/findings", params={"q": "CVE-2021-23337"}).json()["items"]
    assert items[0]["in_kev"] is True
    assert items[0]["priority"] in ("P0", "P1")
    assert "CISA KEV" in items[0]["priority_reason"]
    internal = new_project(alice, internet_facing=False)
    jvt_upload(alice, internal, findings)
    other = alice.get(f"/api/v1/projects/{internal}/findings", params={"q": "CVE-2021-23337"}).json()["items"]
    assert other[0]["priority"] >= items[0]["priority"]


def test_sca_from_two_engines_is_one_finding_with_upgrade_group(alice):
    root = "/opt/jvt/examples/vulnerable-app"
    fs = parse_osv(json.loads((FX / "osv.json").read_text()), root) + \
        parse_trivy_vulns(json.loads((FX / "trivy-fs.json").read_text()), root)
    p = new_project(alice)
    stats = jvt_upload(alice, p, fs)["stats"]
    assert stats["unique"] < stats["raw"]
    assert stats["noise_reduction"] > 0.4
    groups = alice.get(f"/api/v1/projects/{p}/upgrades").json()
    lodash = next(g for g in groups if g["package"] == "lodash")
    assert lodash["count"] >= 3
    assert version_key(lodash["upgrade_to"]) >= version_key("4.17.21")


def test_triage_rules(alice):
    p = new_project(alice)
    jvt_upload(alice, p, [sast("x()")])
    fid = alice.get(f"/api/v1/projects/{p}/findings").json()["items"][0]["id"]
    url = f"/api/v1/findings/{fid}"
    assert alice.patch(url, json={"state": "false_positive"}).status_code == 422  # reason required
    assert alice.patch(url, json={"state": "accepted", "reason": "legacy"}).status_code == 422  # needs expiry
    far = (datetime.now(UTC) + timedelta(days=400)).isoformat()
    assert alice.patch(url, json={"state": "accepted", "reason": "legacy", "risk_accepted_until": far}).status_code == 422
    soon = (datetime.now(UTC) + timedelta(days=30)).isoformat()
    r = alice.patch(url, json={"state": "accepted", "reason": "Behind VPN until Q3", "risk_accepted_until": soon})
    assert r.status_code == 200 and r.json()["state"] == "accepted"
    assert alice.post(f"{url}/comments", json={"body": "Ticket SEC-12"}).status_code == 201
    kinds = [e["kind"] for e in alice.get(url).json()["events"]]
    assert kinds == ["state", "comment"]
    log = alice.get(f"/api/v1/orgs/{alice.org_id}/audit-log").json()
    assert any(e["action"] == "finding.triage" for e in log)


def test_risk_acceptance_expiry(alice, db):
    from jenavulntrac.models import Finding
    from jenavulntrac.worker import scheduler_tick
    p = new_project(alice)
    jvt_upload(alice, p, [sast("y()")])
    fid = alice.get(f"/api/v1/projects/{p}/findings").json()["items"][0]["id"]
    soon = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    alice.patch(f"/api/v1/findings/{fid}", json={"state": "accepted", "reason": "short", "risk_accepted_until": soon})
    f = db.get(Finding, uuid.UUID(fid))
    f.risk_accepted_until = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    scheduler_tick()
    db.expire_all()
    assert db.get(Finding, uuid.UUID(fid)).state == "open"


def test_bulk_and_filters(alice):
    p = new_project(alice)
    jvt_upload(alice, p, [sast("a()"), sast("b()", sev="low"), sast("c()")])
    items = alice.get(f"/api/v1/projects/{p}/findings").json()["items"]
    r = alice.post("/api/v1/findings/bulk", json={"ids": [i["id"] for i in items[:2]], "state": "confirmed",
                                                   "reason": "triaged in standup"})
    assert r.json()["updated"] == 2
    assert alice.get(f"/api/v1/projects/{p}/findings", params={"state": "confirmed"}).json()["total"] == 2
    assert alice.get(f"/api/v1/projects/{p}/findings", params={"q": "b()"}).json()["total"] == 1


def test_ignore_rule_suppresses(alice):
    p = new_project(alice)
    alice.post(f"/api/v1/projects/{p}/ignore-rules", json={"path_glob": "tests/*", "reason": "test fixtures"})
    f = sast("z()")
    f.location["file"] = "tests/test_db.py"
    stats = jvt_upload(alice, p, [f, sast("real()")])["stats"]
    assert stats["ignored"] == 1
    assert alice.get(f"/api/v1/projects/{p}/findings").json()["total"] == 1


def test_csv_export_neutralizes_formulas(alice):
    p = new_project(alice)
    evil = NormalizedFinding(type="sast", engine="x", rule_id="r", title="=HYPERLINK(\"http://evil\")",
                             location={"file": "a.py"})
    jvt_upload(alice, p, [evil])
    body = alice.get(f"/api/v1/projects/{p}/export", params={"format": "csv"}).text
    row = list(csv.reader(io.StringIO(body)))[1]
    assert row[4].startswith("'=")
    sarif = alice.get(f"/api/v1/projects/{p}/export", params={"format": "sarif"}).json()
    assert sarif["runs"][0]["results"][0]["ruleId"] == "r"


def test_dashboard(alice):
    p = new_project(alice)
    jvt_upload(alice, p, [sast("a()"), sast("b()")])
    d = alice.get(f"/api/v1/orgs/{alice.org_id}/dashboard").json()
    assert d["open_total"] == 2 and len(d["trend"]) == 30 and d["top_projects"][0]["open"] == 2


def test_demo_org_is_public_and_read_only(db, alice, anon):
    org = Org(name="Demo", slug=f"demo-{uuid.uuid4().hex[:6]}", is_demo=True)
    db.add(org)
    db.commit()
    assert anon.get(f"/api/v1/orgs/{org.id}/projects").status_code == 200
    assert anon.get(f"/api/v1/orgs/{org.id}/dashboard").status_code == 200
    assert alice.post(f"/api/v1/orgs/{org.id}/projects", json={"name": "x"}).status_code in (403, 404)
    assert anon.get(f"/api/v1/orgs/{org.id}/members").status_code == 401
    db.delete(org)
    db.commit()


def test_ai_requires_provider_and_uses_cache(alice, monkeypatch):
    from jenavulntrac.api import findings as fapi
    p = new_project(alice)
    jvt_upload(alice, p, [sast("q()")])
    fid = alice.get(f"/api/v1/projects/{p}/findings").json()["items"][0]["id"]
    assert alice.post(f"/api/v1/findings/{fid}/ai/explain").status_code == 409
    r = alice.put(f"/api/v1/orgs/{alice.org_id}/ai-provider",
                  json={"kind": "anthropic", "model": "claude-opus-5-5", "api_key": "sk-test"})
    assert r.status_code == 200
    calls = []

    def fake(provider, task, f):
        calls.append(task)
        assert "q()" in str(f.evidence)
        return {"summary": "s", "impact": "i", "exploitability": "e"}
    monkeypatch.setattr(fapi, "run_ai", fake)
    first = alice.post(f"/api/v1/findings/{fid}/ai/explain").json()
    again = alice.post(f"/api/v1/findings/{fid}/ai/explain").json()
    assert first["summary"] == "s" and again == first and calls == ["explain"]
    # the key is stored encrypted, never returned
    cfg = alice.get(f"/api/v1/orgs/{alice.org_id}/ai-provider").json()
    assert cfg["has_key"] is True and "sk-test" not in json.dumps(cfg)


def test_ai_never_sends_secret_values():
    from jenavulntrac.ai import finding_context
    from jenavulntrac.models import Finding
    f = Finding(type="secret", rule_id="generic-api-key", title="t", severity="high", cwe=[], vuln_ids=[],
                location={"file": "config.js"}, evidence={"snippet": "api_key='SUPERSECRET123'",
                                                          "secret_preview": "SUPE…"})
    assert "SUPERSECRET" not in json.dumps(finding_context(f))


def test_ingest_direct(db, alice):
    from jenavulntrac.models import Project
    p = db.get(Project, uuid.UUID(new_project(alice)))
    scan = Scan(org_id=p.org_id, project_id=p.id, status="running")
    db.add(scan)
    db.flush()
    stats = ingest(db, scan, [sast("a()"), sast("a()", 9, rule="rule-b")], "t", {"sast"})
    db.commit()
    assert stats["raw"] == 2 and stats["unique"] == 1  # two rules, same line + CWE
