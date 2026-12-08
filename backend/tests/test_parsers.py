"""Parsers run against real output captured from the pinned engine versions scanning examples/vulnerable-app."""

import json
from pathlib import Path

from jenavulntrac.risk.ingest import merge
from jenavulntrac.scanners.engines import (
    parse_gitleaks,
    parse_opengrep,
    parse_osv,
    parse_trivy_config,
    parse_trivy_vulns,
    rules_prefix_for,
)
from jenavulntrac.scanners.importers import parse_cyclonedx, parse_import, parse_sarif

FX = Path(__file__).parent / "fixtures"
ROOT = "/opt/jvt/examples/vulnerable-app"


def load(name):
    return json.loads((FX / name).read_text(encoding="utf-8"))


def test_osv():
    fs = parse_osv(load("osv.json"), ROOT)
    assert len(fs) > 50
    lodash = [f for f in fs if f.package == "lodash"]
    assert lodash and all(f.ecosystem == "npm" and f.installed_version == "4.17.15" for f in lodash)
    f = next(f for f in fs if f.rule_id == "CVE-2021-23337")  # lodash command injection
    assert "GHSA-35jh-r3h4-6jhm" in f.vuln_ids
    assert f.fixed_version.startswith("4.17.21")
    assert f.location["file"] == "package-lock.json"
    assert f.cvss_vector.startswith("CVSS:")


def test_trivy_vulns_and_canonical_ids():
    fs = parse_trivy_vulns(load("trivy-fs.json"), ROOT)
    assert len(fs) > 30
    assert all(f.type == "sca" and f.engine == "trivy" for f in fs)
    assert {f.ecosystem for f in fs} >= {"npm", "pypi"}
    pyyaml = [f for f in fs if f.package == "pyyaml"]
    assert pyyaml, "PyPI names are normalized to lowercase"


def test_osv_and_trivy_merge_into_one_finding():
    both = parse_osv(load("osv.json"), ROOT) + parse_trivy_vulns(load("trivy-fs.json"), ROOT)
    merged = merge(both, "p", "t")
    lodash_cmd = [m for m in merged.values() if m.f.rule_id == "CVE-2021-23337"]
    assert len(lodash_cmd) == 1
    assert lodash_cmd[0].sources == {"osv-scanner", "trivy"}


def test_trivy_config():
    fs = parse_trivy_config(load("trivy-config.json"), ROOT)
    files = {f.location["file"] for f in fs}
    assert {"Dockerfile", "infra/main.tf", "k8s/deployment.yaml"} <= files
    assert all(f.type == "iac" and f.rule_id for f in fs)


def test_gitleaks_never_keeps_the_secret():
    raw = load("gitleaks.json")
    fs = parse_gitleaks(raw, ROOT)
    assert len(fs) == len(raw) >= 1
    for f, leak in zip(fs, raw, strict=True):
        dumped = f.model_dump_json()
        assert leak["Secret"] not in dumped
        assert len(f.evidence["secret_hash"]) == 64
        assert f.location["file"] == "config.js"


def test_opengrep_prefix_and_cwe():
    fs = parse_opengrep(load("opengrep.json"), ROOT, rules_prefix_for("/opt/jvt/rules"))
    assert len(fs) > 10
    assert not any(f.rule_id.startswith("opt.") for f in fs)
    sqli = [f for f in fs if f.location["file"] == "app.py" and "CWE-89" in f.cwe]
    assert sqli
    merged = merge(sqli, "p", "t")
    assert len(merged) < len(sqli), "several rules on the same SQL injection collapse into one finding"


def test_sarif_import():
    sarif = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL", "rules": [
        {"id": "js/sql-injection", "shortDescription": {"text": "SQL injection"},
         "properties": {"security-severity": "8.8", "tags": ["security", "external/cwe/cwe-089"]}}]}},
        "results": [{"ruleId": "js/sql-injection", "level": "error", "message": {"text": "Query built from user input"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/db.js"},
                                                         "region": {"startLine": 12}}}]}]}]}
    [f] = parse_sarif(sarif)
    assert f.type == "sast" and f.severity == "high" and f.cwe == ["CWE-89"]
    assert f.location == {"file": "src/db.js", "start_line": 12, "end_line": None}


def test_cyclonedx_vex_skips_not_affected():
    bom = {"bomFormat": "CycloneDX", "components": [{"bom-ref": "a", "name": "lodash", "version": "4.17.15",
                                                    "purl": "pkg:npm/lodash@4.17.15"}],
           "vulnerabilities": [
               {"id": "CVE-2021-23337", "ratings": [{"score": 7.2, "severity": "high"}], "affects": [{"ref": "a"}]},
               {"id": "CVE-2020-8203", "affects": [{"ref": "a"}], "analysis": {"state": "not_affected"}}]}
    fs = parse_cyclonedx(bom)
    assert [f.rule_id for f in fs] == ["CVE-2021-23337"]
    assert fs[0].package == "lodash" and fs[0].ecosystem == "npm"


def test_import_rejects_garbage():
    import pytest

    from jenavulntrac.scanners.importers import ImportErrorBadFile
    with pytest.raises(ImportErrorBadFile):
        parse_import("sarif", b"not json")
    with pytest.raises(ImportErrorBadFile):
        parse_import("cyclonedx", b'{"hello": 1}')
    with pytest.raises(ImportErrorBadFile):
        parse_import("nope", b"{}")


def test_zap_alerts_and_path_template():
    from jenavulntrac.risk.fingerprint import fingerprint
    from jenavulntrac.scanners.zap import parse_zap
    alerts = [{"pluginId": "10038", "name": "Content Security Policy (CSP) Header Not Set", "risk": "Medium",
               "confidence": "High", "url": "https://app.example.com/orders/12345", "method": "GET", "param": "",
               "cweid": "693", "description": "d", "solution": "Set a CSP header.", "reference": "https://owasp.org/x"},
              {"pluginId": "10038", "name": "Content Security Policy (CSP) Header Not Set", "risk": "Medium",
               "url": "https://app.example.com/orders/67890", "method": "GET", "param": "", "cweid": "693"},
              {"pluginId": "10116", "name": "ZAP is Out of Date", "risk": "Low", "url": "https://app.example.com/"}]
    a, b = parse_zap(alerts)
    assert a.type == "dast" and a.severity == "medium" and a.cwe == ["CWE-693"]
    assert a.location["path_template"] == "/orders/{id}"
    assert fingerprint("p", "t", a) == fingerprint("p", "t", b), "same issue on two ids is one finding"
