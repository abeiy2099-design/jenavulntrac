import io
import stat
import zipfile
from pathlib import Path

import pytest

from jenavulntrac.netguard import BlockedAddress, check_url, is_public_ip, normalize_domain
from jenavulntrac.normalized import NormalizedFinding
from jenavulntrac.risk.fingerprint import fingerprint
from jenavulntrac.risk.ingest import parse_jvtignore, rule_matches, upgrade_target
from jenavulntrac.risk.policy import TABLE, RiskInput, prioritize
from jenavulntrac.scanners.base import redact
from jenavulntrac.scanners.ecosystems import canonical_vuln_id
from jenavulntrac.source import SourceError, extract_zip

NET = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # network, no auth, total impact
LOCAL_PARTIAL = "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"


# ---- priority table (one assertion per BOD 26-04 row family) ------------------------------
@pytest.mark.parametrize("exposed,kev,vector,expected,days", [
    (True, True, NET, "P0", 3),                 # exposed + KEV + automatable + total
    (False, True, NET, "P0", 3),                # internal + KEV + automatable + total
    (True, False, NET, "P1", 3),                # exposed + automatable + total
    (True, True, LOCAL_PARTIAL, "P2", 14),      # exposed + KEV, not automatable, partial
    (False, True, LOCAL_PARTIAL, "P2", 14),     # internal + KEV
    (True, False, LOCAL_PARTIAL, "P3", 60),     # exposed, nothing else
    (False, False, NET, "P3", 60),              # internal + automatable
    (False, False, LOCAL_PARTIAL, "P4", None),  # internal, not exploitable at scale
])
def test_priority_rows(exposed, kev, vector, expected, days):
    prio, reason, d = prioritize(RiskInput(type="sca", severity="high", cvss_vector=vector, in_kev=kev,
                                           internet_facing=exposed))
    assert (prio, d) == (expected, days)
    assert reason.startswith(f"{expected}:")
    if kev:
        assert "CISA KEV" in reason


def test_table_is_complete():
    assert len(TABLE) == 16 and {v[0] for v in TABLE.values()} <= {"P0", "P1", "P2", "P3", "P4"}


def test_secret_is_always_p1():
    assert prioritize(RiskInput(type="secret", severity="high", internet_facing=False))[0] == "P1"


def test_epss_makes_it_automatable():
    p, reason, _ = prioritize(RiskInput(type="sca", severity="high", cvss_vector=LOCAL_PARTIAL, epss=0.4,
                                        internet_facing=True))
    assert p == "P2" and "EPSS" in reason


def test_low_and_info_severity_are_capped():
    assert prioritize(RiskInput(type="sca", severity="low", cvss_vector=NET))[0] == "P3"
    assert prioritize(RiskInput(type="dast", severity="info"))[0] == "P4"


def test_custom_sla_days():
    _, reason, days = prioritize(RiskInput(type="sca", severity="high", cvss_vector=NET), {"P1": 7})
    assert days == 7 and "7 days" in reason


# ---- fingerprints ---------------------------------------------------------------------------
def sast(line: int, rule="r1", cwe=("CWE-89",), code="db.execute(q % name)"):
    return NormalizedFinding(type="sast", engine="opengrep", rule_id=rule, title="t", cwe=list(cwe),
                             location={"file": "app.py", "start_line": line}, evidence={"snippet": code})


def test_fingerprint_survives_line_shift():
    assert fingerprint("p", "t", sast(10)) == fingerprint("p", "t", sast(42))


def test_fingerprint_differs_by_code_and_project():
    assert fingerprint("p", "t", sast(10)) != fingerprint("p", "t", sast(10, code="other()"))
    assert fingerprint("p", "t", sast(10)) != fingerprint("q", "t", sast(10))


def test_canonical_vuln_id_prefers_lowest_cve():
    assert canonical_vuln_id(["GHSA-x", "CVE-2021-9999", "CVE-2020-10"]) == "CVE-2020-10"
    assert canonical_vuln_id(["GHSA-b", "PYSEC-1"]) == "GHSA-b"


def test_upgrade_target_picks_fix_above_installed():
    assert upgrade_target(["4.17.21", "4.17.16, 3.10.2", "4.17.19"], "4.17.15") == "4.17.21"
    assert upgrade_target(["2.0.1, 1.2.6"], "1.2.0") == "1.2.6"
    assert upgrade_target([">=4.17.19", "^4.17.21"], "4.17.15") == "4.17.21"


# ---- ignore rules ---------------------------------------------------------------------------
def test_jvtignore(tmp_path: Path):
    (tmp_path / ".jvtignore").write_text("path:tests/**  # fixtures\ncve:CVE-2020-1\nbogus line\n")
    rules = parse_jvtignore(tmp_path)
    assert len(rules) == 2
    f = sast(1)
    f.location["file"] = "tests/data/x.py"
    assert rule_matches(rules[0], f)
    dep = NormalizedFinding(type="sca", engine="trivy", rule_id="CVE-2020-1", title="t", vuln_ids=["CVE-2020-1"])
    assert rule_matches(rules[1], dep) and not rule_matches(rules[0], dep)


# ---- SSRF guard -----------------------------------------------------------------------------
@pytest.mark.parametrize("ip", ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
                                "100.64.0.1", "0.0.0.0", "::1", "fd00::1", "::ffff:127.0.0.1", "224.0.0.1"])
def test_private_ips_blocked(ip):
    assert not is_public_ip(ip)


def test_public_ip_allowed():
    assert is_public_ip("1.1.1.1") and is_public_ip("2606:4700:4700::1111")


@pytest.mark.parametrize("url", ["http://169.254.169.254/latest/meta-data", "https://127.0.0.1/",
                                 "https://localhost/x", "file:///etc/passwd", "https://user:pw@github.com/a/b",
                                 "ssh://github.com/a/b", "https://[::1]/"])
def test_check_url_blocks(url):
    with pytest.raises(BlockedAddress):
        check_url(url, ("https",))


def test_check_url_allowlist():
    with pytest.raises(BlockedAddress):
        check_url("https://evil.example/repo", ("https",), ("github.com",))


def test_normalize_domain():
    assert normalize_domain("https://App.Example.com/path") == "app.example.com"
    for bad in ["localhost", "-bad.com", "a..b", "exa mple.com"]:
        with pytest.raises(ValueError):
            normalize_domain(bad)


# ---- zip extraction -------------------------------------------------------------------------
def make_zip(path: Path, entries: dict[str, bytes], symlink: str | None = None) -> Path:
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")
    return path


def test_zip_ok(tmp_path):
    extract_zip(make_zip(tmp_path / "a.zip", {"src/app.py": b"print(1)"}), tmp_path / "out")
    assert (tmp_path / "out/src/app.py").read_text() == "print(1)"


@pytest.mark.parametrize("name", ["../evil.py", "/abs/evil.py", "a/../../evil.py"])
def test_zip_slip_rejected(tmp_path, name):
    with pytest.raises(SourceError):
        extract_zip(make_zip(tmp_path / "a.zip", {name: b"x"}), tmp_path / "out")


def test_zip_symlink_skipped(tmp_path):
    extract_zip(make_zip(tmp_path / "a.zip", {"ok.txt": b"x"}, symlink="link"), tmp_path / "out")
    assert not (tmp_path / "out/link").exists()


def test_zip_bomb_rejected(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"0" * (3 * 1024 * 1024))
    (tmp_path / "b.zip").write_bytes(buf.getvalue())
    with pytest.raises(SourceError):
        extract_zip(tmp_path / "b.zip", tmp_path / "out", max_mb=1)


def test_redact():
    out = redact('password = "hunter22222"\nkey=AKIAABCDEFGHIJKLMNOP')
    assert "hunter22222" not in out and "AKIAABCDEFGHIJKLMNOP" not in out


def test_kev_falls_back_to_mirror(monkeypatch, db):
    import httpx

    from jenavulntrac import enrich
    from jenavulntrac.models import VulnIntel
    calls = []

    def fake_get(url, **kw):
        calls.append(url)
        req = httpx.Request("GET", url)
        if "cisa.gov" in url:
            return httpx.Response(403, request=req)
        return httpx.Response(200, request=req, json={"vulnerabilities": [
            {"cveID": "CVE-2099-0001", "knownRansomwareCampaignUse": "Known", "dateAdded": "2099-01-01"}]})
    monkeypatch.setattr(enrich.httpx, "get", fake_get)
    assert enrich.sync_kev(db) == 1
    assert len(calls) == 2 and db.get(VulnIntel, "CVE-2099-0001").kev_ransomware
