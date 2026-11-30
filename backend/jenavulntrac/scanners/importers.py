"""Import results from other tools: SARIF 2.1.0, CycloneDX (with vulnerabilities/VEX), native tool JSON,
or JenaVulnTrac's own normalized JSON (what `jvt scan` uploads)."""

import json
import re

from ..normalized import NormalizedFinding, cwe_list, norm_severity, severity_from_cvss
from .base import snippet
from .ecosystems import canonical_ecosystem, canonical_package, canonical_vuln_id
from .engines import parse_gitleaks, parse_opengrep, parse_osv, parse_trivy_config, parse_trivy_vulns
from .zap import parse_zap

_CWE_TAG = re.compile(r"cwe[-_/:]?0*(\d+)", re.I)
FORMATS = ("sarif", "cyclonedx", "trivy", "osv", "gitleaks", "opengrep", "zap", "jvt")


class ImportErrorBadFile(ValueError):
    pass


def _sarif_type(tool: str, rule_id: str, tags: list[str]) -> str:
    t = tool.lower()
    tags_l = [x.lower() for x in tags]
    if rule_id.upper().startswith(("CVE-", "GHSA-")) or "vulnerability" in tags_l and "dependency" in tags_l:
        return "sca"
    if "secret" in t or "gitleaks" in t or "secret" in tags_l:
        return "secret"
    if any(k in t for k in ("checkov", "tfsec", "kics", "terrascan")) or "iac" in tags_l:
        return "iac"
    if "zap" in t or "dast" in tags_l:
        return "dast"
    return "sast"


def parse_sarif(data: dict) -> list[NormalizedFinding]:
    if not isinstance(data, dict) or "runs" not in data:
        raise ImportErrorBadFile("Not a SARIF file (missing 'runs')")
    out: list[NormalizedFinding] = []
    for run in data.get("runs") or []:
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool = driver.get("name", "sarif")
        rules = {r.get("id"): r for r in driver.get("rules") or []}
        for res in run.get("results") or []:
            rid = res.get("ruleId") or (res.get("rule") or {}).get("id") or "unknown"
            rule = rules.get(rid) or {}
            props = rule.get("properties") or {}
            tags = [str(t) for t in props.get("tags") or []]
            score = None
            try:
                score = float(props.get("security-severity")) if props.get("security-severity") else None
            except ValueError:
                score = None
            level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            region = loc.get("region") or {}
            msg = (res.get("message") or {}).get("text") or (rule.get("shortDescription") or {}).get("text") or rid
            out.append(NormalizedFinding(
                type=_sarif_type(tool, rid, tags), engine=f"sarif:{tool}"[:60], rule_id=str(rid)[:300],
                vuln_ids=[rid] if rid.upper().startswith(("CVE-", "GHSA-")) else [],
                title=((rule.get("shortDescription") or {}).get("text") or msg).split("\n")[0][:300],
                description=msg[:5000], severity=severity_from_cvss(score) or norm_severity(level), cvss_score=score,
                cwe=cwe_list([f"CWE-{m.group(1)}" for t in tags if (m := _CWE_TAG.search(t))]),
                location={"file": (loc.get("artifactLocation") or {}).get("uri", ""),
                          "start_line": region.get("startLine"), "end_line": region.get("endLine")},
                evidence={"snippet": snippet((region.get("snippet") or {}).get("text", ""))},
                references=[rule["helpUri"]] if rule.get("helpUri") else [],
            ))
    return out


def parse_cyclonedx(data: dict) -> list[NormalizedFinding]:
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise ImportErrorBadFile("Not a CycloneDX file")
    comps = {}
    def walk(cs):
        for c in cs or []:
            comps[c.get("bom-ref")] = c
            walk(c.get("components"))
    walk(data.get("components"))
    out: list[NormalizedFinding] = []
    for v in data.get("vulnerabilities") or []:
        analysis = (v.get("analysis") or {}).get("state", "")
        if analysis in ("not_affected", "false_positive", "resolved"):
            continue  # VEX says it does not apply
        ratings = v.get("ratings") or []
        best = max(ratings, key=lambda r: r.get("score") or 0, default={})
        ids = [v.get("id", "")] + [r.get("id", "") for r in v.get("references") or []]
        for aff in v.get("affects") or [{}]:
            c = comps.get(aff.get("ref"), {})
            purl = c.get("purl", "")
            eco = canonical_ecosystem(purl.split(":")[1].split("/")[0]) if purl.startswith("pkg:") else ""
            out.append(NormalizedFinding(
                type="sca", engine="cyclonedx", rule_id=canonical_vuln_id(ids) or "unknown",
                vuln_ids=sorted(set(filter(None, ids))), title=(v.get("description") or v.get("id", ""))[:300],
                description=(v.get("detail") or v.get("description") or "")[:5000],
                severity=norm_severity(best.get("severity")) if best.get("severity") else (
                    severity_from_cvss(best.get("score")) or "medium"),
                cvss_score=best.get("score"), cvss_vector=best.get("vector", "") or "",
                cwe=cwe_list(v.get("cwes")), package=canonical_package(eco, c.get("name", "")), ecosystem=eco,
                installed_version=c.get("version", ""), remediation=v.get("recommendation", "") or "",
                location={"file": "sbom"}, references=[a.get("url") for a in v.get("advisories") or [] if a.get("url")],
            ))
    return out


def parse_import(fmt: str, raw: bytes) -> list[NormalizedFinding]:
    if fmt not in FORMATS:
        raise ImportErrorBadFile(f"Unknown format. Use one of: {', '.join(FORMATS)}")
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ImportErrorBadFile("File is not valid JSON") from e
    try:
        if fmt == "sarif":
            return parse_sarif(data)
        if fmt == "cyclonedx":
            return parse_cyclonedx(data)
        if fmt == "trivy":
            return parse_trivy_vulns(data) + parse_trivy_config(data)
        if fmt == "osv":
            return parse_osv(data)
        if fmt == "gitleaks":
            return parse_gitleaks(data if isinstance(data, list) else [])
        if fmt == "opengrep":
            return parse_opengrep(data)
        if fmt == "zap":
            alerts = data.get("alerts") if isinstance(data, dict) else data
            if isinstance(data, dict) and "site" in data:  # zap-baseline JSON report
                alerts = [{**a, "pluginId": a.get("pluginid"), "name": a.get("alert"),
                           "risk": a.get("riskdesc", "").split(" ")[0], "url": (a.get("instances") or [{}])[0].get("uri"),
                           "solution": a.get("solution")} for s in data["site"] for a in s.get("alerts") or []]
            return parse_zap(alerts or [])
        items = data.get("findings") if isinstance(data, dict) else data
        return [NormalizedFinding.model_validate(i) for i in items or []]
    except ImportErrorBadFile:
        raise
    except (KeyError, TypeError, AttributeError, ValueError) as e:
        raise ImportErrorBadFile(f"Could not read this {fmt} file: {e}") from e
