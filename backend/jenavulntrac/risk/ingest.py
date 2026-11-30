"""Turn a batch of normalized findings into tracked findings: merge, dedup, suppress, enrich, prioritize,
upsert and auto-close."""

import fnmatch
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..enrich import intel_for, refresh_epss
from ..models import Finding, FindingEvent, IgnoreRule, Org, Project, Scan
from ..normalized import SEVERITY_RANK, NormalizedFinding
from ..scanners.ecosystems import version_key
from .fingerprint import fingerprint, group_key
from .policy import RiskInput, due_date, prioritize

OPEN_STATES = ("open", "confirmed")


@dataclass
class Merged:
    f: NormalizedFinding
    sources: set[str] = field(default_factory=set)


def merge(items: list[NormalizedFinding], project_id: str, target_key: str) -> dict[str, Merged]:
    out: dict[str, Merged] = {}
    for f in items:
        fp = fingerprint(project_id, target_key, f)
        m = out.get(fp)
        if not m:
            out[fp] = Merged(f.model_copy(deep=True), {f.engine})
            continue
        m.sources.add(f.engine)
        a = m.f
        if f.rule_id != a.rule_id and f.type in ("sast", "iac"):
            also = a.evidence.setdefault("also_matched", [])
            if SEVERITY_RANK[f.severity] > SEVERITY_RANK[a.severity]:  # lead with the most severe rule
                also.append(a.rule_id)
                a.rule_id, a.title, a.remediation = f.rule_id, f.title, f.remediation or a.remediation
            elif f.rule_id not in also:
                also.append(f.rule_id)
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[a.severity]:
            a.severity = f.severity
        a.vuln_ids = sorted(set(a.vuln_ids) | set(f.vuln_ids))
        a.cwe = sorted(set(a.cwe) | set(f.cwe))
        a.references = list(dict.fromkeys(a.references + f.references))[:12]
        if not a.cvss_vector and f.cvss_vector:
            a.cvss_vector, a.cvss_score = f.cvss_vector, f.cvss_score
        a.cvss_score = a.cvss_score or f.cvss_score
        a.fixed_version = a.fixed_version or f.fixed_version
        # keep a descriptive title over a bare "CVE-x in pkg" placeholder
        if a.title.startswith(a.rule_id) and not f.title.startswith(f.rule_id):
            a.title = f.title
        if len(f.description) > len(a.description):
            a.description = f.description
        a.remediation = a.remediation or f.remediation
    return out


def parse_jvtignore(src: Path | None) -> list[IgnoreRule]:
    """`.jvtignore` lines: `path:tests/**`, `rule:<id>`, `cve:CVE-...`, `package:<name>`  # reason"""
    if not src or not (src / ".jvtignore").is_file():
        return []
    rules = []
    for line in (src / ".jvtignore").read_text(encoding="utf-8", errors="replace").splitlines()[:500]:
        body, _, reason = line.partition("#")
        body = body.strip()
        if ":" not in body:
            continue
        key, val = (s.strip() for s in body.split(":", 1))
        field_name = {"path": "path_glob", "rule": "rule_id", "cve": "vuln_id", "vuln": "vuln_id",
                      "package": "package"}.get(key.lower())
        if field_name and val:
            rules.append(IgnoreRule(**{field_name: val}, reason=f".jvtignore: {reason.strip() or body}"))
    return rules


def rule_matches(rule: IgnoreRule, f: NormalizedFinding) -> bool:
    conds = []
    if rule.path_glob:
        path = (f.location or {}).get("file") or (f.location or {}).get("url") or ""
        conds.append(fnmatch.fnmatch(path, rule.path_glob) or fnmatch.fnmatch(path, rule.path_glob.rstrip("*")+"*"))
    if rule.rule_id:
        conds.append(rule.rule_id == f.rule_id)
    if rule.package:
        conds.append(rule.package.lower() == f.package.lower())
    if rule.vuln_id:
        conds.append(rule.vuln_id.upper() in {v.upper() for v in f.vuln_ids + [f.rule_id]})
    return bool(conds) and all(conds)


def active_rules(db: Session, org_id, project_id) -> list[IgnoreRule]:
    now = datetime.now(UTC)
    rows = db.scalars(select(IgnoreRule).where(IgnoreRule.org_id == org_id,
                                               (IgnoreRule.project_id == project_id) | IgnoreRule.project_id.is_(None)))
    return [r for r in rows if not r.expires_at or r.expires_at > now]


def ingest(db: Session, scan: Scan, items: list[NormalizedFinding], target_key: str,
           complete_types: set[str], src: Path | None = None) -> dict:
    project = db.get(Project, scan.project_id)
    org = db.get(Org, scan.org_id)
    assert project and org
    now = datetime.now(UTC)
    merged = merge(items, str(project.id), target_key)

    all_ids = sorted({v for m in merged.values() for v in m.f.vuln_ids + [m.f.rule_id]})
    refresh_epss(db, all_ids)
    intel = intel_for(db, all_ids)
    rules = active_rules(db, org.id, project.id) + parse_jvtignore(src)
    existing = {f.fingerprint: f for f in db.scalars(
        select(Finding).where(Finding.project_id == project.id, Finding.fingerprint.in_(list(merged))))}

    stats = {"raw": len(items), "unique": len(merged), "new": 0, "reopened": 0, "fixed": 0, "ignored": 0,
             "by_priority": {}, "by_type": {}, "new_urgent": []}
    for fp, m in merged.items():
        f = m.f
        intels = [intel[i.upper()] for i in f.vuln_ids + [f.rule_id] if i.upper() in intel]
        in_kev = any(i.in_kev for i in intels)
        epss_vals = [(i.epss, i.epss_percentile) for i in intels if i.epss is not None]
        epss, pct = max(epss_vals) if epss_vals else (None, None)
        prio, reason, days = prioritize(RiskInput(
            type=f.type, severity=f.severity, cvss_vector=f.cvss_vector, cwe=tuple(f.cwe), epss=epss, in_kev=in_kev,
            kev_ransomware=any(i.kev_ransomware for i in intels), internet_facing=project.internet_facing),
            org.sla_days)
        ignore = next((r for r in rules if rule_matches(r, f)), None)
        row = existing.get(fp)
        fields = dict(
            type=f.type, rule_id=f.rule_id, vuln_ids=f.vuln_ids, title=f.title[:500], description=f.description,
            severity=f.severity, cvss_score=f.cvss_score, cvss_vector=f.cvss_vector, cwe=f.cwe, package=f.package,
            installed_version=f.installed_version, fixed_version=f.fixed_version[:200], location=f.location,
            evidence=f.evidence, references=f.references, remediation=f.remediation, sources=sorted(m.sources),
            epss=epss, epss_percentile=pct, in_kev=in_kev, priority=prio, priority_reason=reason,
            group_key=group_key(f), last_seen_scan=scan.id, last_seen_at=now, target_key=target_key)
        if row is None:
            row = Finding(org_id=org.id, project_id=project.id, fingerprint=fp, first_seen_scan=scan.id,
                          first_seen_at=now, due_at=due_date(now, days), **fields)
            if ignore:
                row.state, row.state_reason = "ignored", f"Ignore rule: {ignore.reason}"
            db.add(row)
            db.flush()
            stats["new"] += 1
            if prio in ("P0", "P1") and not ignore and len(stats["new_urgent"]) < 20:
                stats["new_urgent"].append({"id": str(row.id), "title": row.title, "priority": prio})
        else:
            for k, v in fields.items():
                setattr(row, k, v)
            row.due_at = due_date(row.first_seen_at, days)
            if row.state == "fixed":
                row.state, row.fixed_at, row.state_reason = "open", None, "Reappeared in a later scan"
                db.add(FindingEvent(finding_id=row.id, org_id=org.id, kind="auto", from_state="fixed",
                                    to_state="open", body=f"Seen again in scan {scan.id}"))
                stats["reopened"] += 1
            if ignore and row.state in OPEN_STATES:
                db.add(FindingEvent(finding_id=row.id, org_id=org.id, kind="auto", from_state=row.state,
                                    to_state="ignored", body=f"Ignore rule: {ignore.reason}"))
                row.state, row.state_reason = "ignored", f"Ignore rule: {ignore.reason}"
            elif not ignore and row.state == "ignored" and row.state_reason.startswith("Ignore rule"):
                row.state, row.state_reason = "open", "Ignore rule no longer matches"
        if row.state == "ignored":
            stats["ignored"] += 1
        else:
            stats["by_priority"][prio] = stats["by_priority"].get(prio, 0) + 1
            stats["by_type"][f.type] = stats["by_type"].get(f.type, 0) + 1

    if complete_types:
        gone = db.scalars(select(Finding).where(
            Finding.project_id == project.id, Finding.target_key == target_key, Finding.type.in_(complete_types),
            Finding.state.in_(OPEN_STATES), Finding.last_seen_scan != scan.id))
        for row in gone:
            db.add(FindingEvent(finding_id=row.id, org_id=org.id, kind="auto", from_state=row.state, to_state="fixed",
                                body=f"Not found in complete scan {scan.id}"))
            row.state, row.fixed_at, row.state_reason = "fixed", now, "No longer detected"
            stats["fixed"] += 1

    groups = {m.f.type + group_key(m.f) if group_key(m.f) else fp for fp, m in merged.items()}
    stats["groups"] = len(groups)
    stats["noise_reduction"] = round(1 - len(groups) / len(items), 3) if items else 0.0
    db.flush()
    return stats


def upgrade_target(fixed_versions: list[str], installed: str = "") -> str:
    """Smallest version that fixes every listed CVE: per CVE take the lowest fix above the installed
    version (several release lines can each have a fix), then the highest of those."""
    mins = []
    cur = version_key(installed) if installed else None
    for fv in fixed_versions:
        # tools write fixes as "4.17.21", ">=4.17.19", "^1.2.6" or "4.17.12, 4.17.21"
        cands = [v.strip().lstrip("<>=~^v ").strip() for v in fv.split(",") if v.strip().lstrip("<>=~^v ")]
        above = [c for c in cands if cur is None or version_key(c) > cur]
        if above or cands:
            mins.append(min(above or cands, key=version_key))
    return max(mins, key=version_key) if mins else ""
