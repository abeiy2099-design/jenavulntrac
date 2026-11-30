"""Priority (P0-P4) and fix-by deadline, modeled on CISA BOD 26-04's decision table.

Inputs: is the asset internet-exposed, is the CVE in CISA KEV, can exploitation be automated, and is the
technical impact total or partial. The table below covers all 16 combinations.
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

DEFAULT_SLA_DAYS: dict[str, int | None] = {"P0": 3, "P1": 3, "P2": 14, "P3": 60, "P4": None}

# CWEs where successful exploitation usually means full control of the component
TOTAL_CONTROL_CWES = {
    "CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-287", "CWE-306", "CWE-434", "CWE-89", "CWE-917",
    "CWE-1336", "CWE-288", "CWE-798", "CWE-269", "CWE-611", "CWE-22",
}

# (exposed, kev, automatable, total_impact) -> (priority, extra note)
TABLE: dict[tuple[bool, bool, bool, bool], tuple[str, str]] = {
    (True, True, True, True): ("P0", "check for compromise"),
    (True, True, False, True): ("P0", "check for compromise"),
    (False, True, True, True): ("P0", "check for compromise"),
    (True, True, True, False): ("P1", ""),
    (True, False, True, True): ("P1", ""),
    (True, True, False, False): ("P2", ""),
    (False, True, True, False): ("P2", ""),
    (False, True, False, True): ("P2", ""),
    (False, True, False, False): ("P2", ""),
    (True, False, True, False): ("P2", ""),
    (True, False, False, True): ("P2", ""),
    (True, False, False, False): ("P3", ""),
    (False, False, True, True): ("P3", ""),
    (False, False, True, False): ("P3", ""),
    (False, False, False, True): ("P4", ""),
    (False, False, False, False): ("P4", ""),
}
assert len(TABLE) == 16


@dataclass
class RiskInput:
    type: str
    severity: str
    cvss_vector: str = ""
    cwe: tuple[str, ...] = ()
    epss: float | None = None
    in_kev: bool = False
    kev_ransomware: bool = False
    internet_facing: bool = True


def _vector_parts(vector: str) -> dict[str, str]:
    parts = {}
    for chunk in vector.split("/"):
        if ":" in chunk:
            k, v = chunk.split(":", 1)
            parts[k] = v
    return parts


def automatable(r: RiskInput) -> tuple[bool, str]:
    if r.type == "secret":
        return True, "a leaked credential can be used directly"
    if r.kev_ransomware:
        return True, "used in ransomware campaigns"
    if r.epss is not None and r.epss >= 0.10:
        return True, f"EPSS {r.epss:.0%} chance of exploitation in 30 days"
    v = _vector_parts(r.cvss_vector)
    if v.get("AV") == "N" and v.get("PR") == "N" and v.get("UI") == "N":
        return True, "exploitable over the network without login or user action"
    if r.type == "dast" and r.severity in ("high", "critical"):
        return True, "found on a live, reachable endpoint"
    if r.type == "sast" and r.severity == "critical":
        return True, "critical code flaw"
    return False, ""


def total_impact(r: RiskInput) -> tuple[bool, str]:
    v = _vector_parts(r.cvss_vector)
    if (v.get("C"), v.get("I"), v.get("A")) == ("H", "H", "H") or (
            v.get("VC"), v.get("VI"), v.get("VA")) == ("H", "H", "H"):
        return True, "full loss of confidentiality, integrity and availability"
    hit = sorted(set(r.cwe) & TOTAL_CONTROL_CWES)
    if hit and r.severity in ("critical", "high"):
        return True, f"{hit[0]} usually gives full control"
    if r.type == "secret":
        return True, "credential grants access"
    return False, ""


def prioritize(r: RiskInput, sla_days: dict | None = None) -> tuple[str, str, int | None]:
    """Returns (priority, plain-English reason, days to fix or None)."""
    days_map = {**DEFAULT_SLA_DAYS, **(sla_days or {})}
    if r.type == "secret":
        return "P1", "Leaked credential → rotate it within 3 days, whatever the exposure.", days_map["P1"]
    exposed = r.internet_facing or r.type == "dast"
    auto, auto_why = automatable(r)
    total, total_why = total_impact(r)
    prio, note = TABLE[(exposed, r.in_kev, auto, total)]
    # Low/info severity without known exploitation can't outrank its own severity
    if not r.in_kev and r.severity == "info":
        prio, note = "P4", ""
    elif not r.in_kev and r.severity == "low" and prio in ("P0", "P1", "P2"):
        prio, note = "P3", ""
    bits = []
    if r.in_kev:
        bits.append("in CISA KEV (exploited in the wild)")
    bits.append("internet-facing" if exposed else "internal")
    if auto:
        bits.append(auto_why)
    if total:
        bits.append(total_why)
    days = days_map.get(prio)
    when = f"fix within {days} days" if days else "fix at the next planned upgrade"
    if note:
        when += f" and {note}"
    return prio, f"{prio}: " + " · ".join(bits) + f" → {when}.", days


def due_date(first_seen: datetime, days: int | None) -> datetime | None:
    return first_seen + timedelta(days=days) if days else None
