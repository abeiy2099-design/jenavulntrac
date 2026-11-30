"""The one internal finding format every scanner parser and importer produces."""

from typing import Literal

from pydantic import BaseModel, Field

FindingType = Literal["sca", "secret", "sast", "iac", "image", "dast"]
Severity = Literal["critical", "high", "medium", "low", "info"]
SEVERITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class NormalizedFinding(BaseModel):
    type: FindingType
    engine: str
    rule_id: str = Field(max_length=300)
    vuln_ids: list[str] = []
    title: str
    description: str = ""
    severity: Severity = "medium"
    cvss_score: float | None = None
    cvss_vector: str = ""
    cwe: list[str] = []
    package: str = ""  # package name (purl without version when available)
    ecosystem: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    # file/start_line/end_line | url/method/param | resource | image
    location: dict = {}
    # snippet (redacted), secret_hash, secret_preview, ...
    evidence: dict = {}
    references: list[str] = []
    remediation: str = ""


def norm_severity(value: str | None, default: Severity = "medium") -> Severity:
    v = (value or "").strip().lower()
    mapping = {
        "critical": "critical", "high": "high", "medium": "medium", "moderate": "medium", "low": "low",
        "info": "info", "informational": "info", "negligible": "info", "unknown": default, "none": "info",
        "error": "high", "warning": "medium", "note": "low",
    }
    return mapping.get(v, default)  # type: ignore[return-value]


def severity_from_cvss(score: float | None) -> Severity | None:
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def cwe_list(values) -> list[str]:
    out = []
    for v in values or []:
        s = str(v).upper().split(":")[0].strip()
        if s.isdigit():
            s = f"CWE-{s}"
        if s.startswith("CWE-") and s not in out:
            out.append(s)
    return out
