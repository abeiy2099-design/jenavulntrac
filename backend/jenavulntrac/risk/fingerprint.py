"""A fingerprint identifies the *issue*, not its exact position, so findings survive line shifts and
re-scans, and the same CVE from two engines collapses into one finding."""

import hashlib
import re
from urllib.parse import urlsplit

from ..normalized import NormalizedFinding
from ..scanners.ecosystems import canonical_vuln_id

_WS = re.compile(r"\s+")


def _h(*parts: str) -> str:
    return hashlib.sha256("\x1f".join(p or "" for p in parts).encode()).hexdigest()


def code_line(f: NormalizedFinding) -> str:
    snip = (f.evidence or {}).get("snippet") or ""
    first = next((ln for ln in snip.splitlines() if ln.strip()), "")
    return _WS.sub(" ", first).strip()


def fingerprint(project_id: str, target_key: str, f: NormalizedFinding) -> str:
    loc = f.location or {}
    if f.type in ("sca", "image"):
        vid = canonical_vuln_id(f.vuln_ids + [f.rule_id])
        scope = loc.get("image", "").split("@")[0].rsplit(":", 1)[0] if f.type == "image" else ""
        return _h(project_id, target_key, f.type, scope, f.ecosystem, f.package.lower(), vid)
    if f.type == "secret":
        return _h(project_id, target_key, "secret", f.rule_id, loc.get("file", ""),
                  (f.evidence or {}).get("secret_hash", ""))
    if f.type == "sast":
        # Several rules often flag the same line for the same weakness (5 rules on one SQL injection is
        # common). Keying on the primary CWE instead of the rule id merges them into one finding.
        key = f.cwe[0] if f.cwe else f.rule_id
        return _h(project_id, target_key, "sast", key, loc.get("file", ""), code_line(f) or
                  str(loc.get("start_line", "")))
    if f.type == "iac":
        return _h(project_id, target_key, "iac", f.rule_id, loc.get("file", ""),
                  loc.get("resource", "") or code_line(f) or str(loc.get("start_line", "")))
    # dast
    host = urlsplit(loc.get("url", "")).hostname or ""
    return _h(project_id, target_key, "dast", f.rule_id, host, loc.get("path_template", ""), loc.get("param", ""))


def group_key(f: NormalizedFinding) -> str:
    if f.type in ("sca", "image") and f.package:
        return f"{f.ecosystem}:{f.package}@{f.installed_version}"
    return ""
