"""OWASP ZAP passive baseline through the ZAP daemon API (spider + passive scan only, no attacks)."""

import re
import time
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from ..config import settings
from ..netguard import check_url
from ..normalized import NormalizedFinding, cwe_list
from .base import EngineResult, redact, timed

ZAP_RISK = {"High": "high", "Medium": "medium", "Low": "low", "Informational": "info"}
_ID_SEGMENT = re.compile(r"^(\d+|[0-9a-f]{8,}|[0-9a-f-]{36})$", re.I)


def path_template(url: str) -> str:
    p = urlsplit(url).path or "/"
    return "/".join("{id}" if _ID_SEGMENT.match(seg) else seg for seg in p.split("/"))


def parse_zap(alerts: list[dict]) -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for a in alerts or []:
        if str(a.get("pluginId")) == "10116":  # "ZAP is Out of Date" describes the scanner, not the site
            continue
        cwe = a.get("cweid")
        refs = [r for r in (a.get("reference") or "").split("\n") if r.strip().startswith("http")]
        out.append(NormalizedFinding(
            type="dast", engine="zap", rule_id=f"zap-{a.get('pluginId', '')}",
            title=a.get("name") or a.get("alert") or "ZAP alert", description=a.get("description", ""),
            severity=ZAP_RISK.get(a.get("risk", ""), "low"),
            cwe=cwe_list([cwe]) if cwe and str(cwe) not in ("-1", "0") else [],
            location={"url": a.get("url", ""), "method": a.get("method", "GET"), "param": a.get("param", ""),
                      "path_template": path_template(a.get("url", ""))},
            evidence={"snippet": redact(a.get("evidence") or "")[:500], "confidence": a.get("confidence", ""),
                      "other": redact(a.get("other") or "")[:500]},
            references=refs[:5], remediation=a.get("solution", ""),
        ))
    return out


def _zap(path: str, **params) -> dict:
    r = httpx.get(f"{settings.zap_api_url}{path}", params={"apikey": settings.zap_api_key, **params}, timeout=30)
    r.raise_for_status()
    return r.json()


@timed
def run_zap(url: str, out_dir: Path, max_minutes: int = 5) -> EngineResult:
    res = EngineResult("zap", ["dast"])
    if not settings.zap_api_url:
        res.status, res.error = "skipped", "DAST add-on (ZAP) is not enabled on this instance"
        return res
    try:
        check_url(url, ("https", "http"))
        res.version = _zap("/JSON/core/view/version/").get("version", "")
        scan_id = _zap("/JSON/spider/action/scan/", url=url, maxChildren="20", recurse="true", subtreeOnly="true")["scan"]
        deadline = time.monotonic() + max_minutes * 60
        while time.monotonic() < deadline:
            if int(_zap("/JSON/spider/view/status/", scanId=scan_id).get("status", 0)) >= 100:
                break
            time.sleep(3)
        else:
            _zap("/JSON/spider/action/stop/", scanId=scan_id)
        while time.monotonic() < deadline + 120:
            if int(_zap("/JSON/pscan/view/recordsToScan/").get("recordsToScan", 0)) == 0:
                break
            time.sleep(2)
        alerts = _zap("/JSON/core/view/alerts/", baseurl=url, start="0", count="2000").get("alerts", [])
        res.findings = parse_zap(alerts)
        _zap("/JSON/core/action/deleteSiteNode/", url=url)  # keep the daemon's memory small
    except Exception as e:  # noqa: BLE001 - any ZAP/API failure becomes a failed engine run, not a crash
        res.status, res.error = "failed", str(e)[:500]
    return res
