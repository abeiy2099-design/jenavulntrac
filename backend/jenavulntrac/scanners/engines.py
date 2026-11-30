"""Adapters for the open-source engines. Each run_* executes the CLI (never the scanned code) and each
parse_* turns the tool's JSON into NormalizedFinding objects. Parsers are pure functions so they are
tested against real, committed tool output in tests/fixtures/."""

import hashlib
from pathlib import Path

from ..config import settings
from ..normalized import NormalizedFinding, cwe_list, norm_severity, severity_from_cvss
from .base import (
    EngineError,
    EngineResult,
    engine_env,
    read_json,
    read_snippet,
    redact,
    rel,
    run_cmd,
    snippet,
    timed,
    tool_version,
)
from .ecosystems import canonical_ecosystem, canonical_package, canonical_vuln_id


# =============================================================================== OSV-Scanner
def _osv_cvss(vulns: list[dict]) -> tuple[str, float | None]:
    vector = ""
    for v in vulns:
        for s in v.get("severity") or []:
            if s.get("type") in ("CVSS_V3", "CVSS_V4") and str(s.get("score", "")).startswith("CVSS:"):
                if not vector or s["type"] == "CVSS_V3":
                    vector = s["score"]
    return vector, None


def _osv_fixed(vulns: list[dict], pkg_name: str) -> str:
    fixed: list[str] = []
    for v in vulns:
        for aff in v.get("affected") or []:
            if (aff.get("package") or {}).get("name", "").lower() != pkg_name.lower():
                continue
            for r in aff.get("ranges") or []:
                for ev in r.get("events") or []:
                    if ev.get("fixed") and ev["fixed"] not in fixed:
                        fixed.append(ev["fixed"])
    return ", ".join(fixed[:3])


def parse_osv(data: dict, root: Path | str = "/") -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for result in (data or {}).get("results") or []:
        src_path = rel((result.get("source") or {}).get("path", ""), root)
        for pkg in result.get("packages") or []:
            p = pkg.get("package") or {}
            vulns_by_id = {v["id"]: v for v in pkg.get("vulnerabilities") or [] if v.get("id")}
            groups = pkg.get("groups") or [{"ids": [vid]} for vid in vulns_by_id]
            for g in groups:
                vulns = [vulns_by_id[i] for i in g.get("ids", []) if i in vulns_by_id]
                if not vulns:
                    continue
                ids = set(g.get("ids", [])) | set(g.get("aliases") or [])
                for v in vulns:
                    ids |= set(v.get("aliases") or [])
                ids_l = sorted(ids)
                canon = canonical_vuln_id(ids_l)
                try:
                    score = float(g.get("max_severity") or 0) or None
                except ValueError:
                    score = None
                vector, _ = _osv_cvss(vulns)
                db_sev = next(((v.get("database_specific") or {}).get("severity") for v in vulns
                               if (v.get("database_specific") or {}).get("severity")), None)
                sev = severity_from_cvss(score) or norm_severity(db_sev)
                cwes = cwe_list([c for v in vulns for c in (v.get("database_specific") or {}).get("cwe_ids") or []])
                main = next((v for v in vulns if v["id"] == canon), vulns[0])
                eco = canonical_ecosystem(p.get("ecosystem", ""))
                refs = [r["url"] for v in vulns for r in (v.get("references") or []) if r.get("url")]
                out.append(NormalizedFinding(
                    type="sca", engine="osv-scanner", rule_id=canon, vuln_ids=ids_l,
                    title=main.get("summary") or f"{canon} in {p.get('name')}",
                    description=(main.get("details") or "")[:5000], severity=sev, cvss_score=score,
                    cvss_vector=vector, cwe=cwes, package=canonical_package(eco, p.get("name", "")), ecosystem=eco,
                    installed_version=p.get("version", ""), fixed_version=_osv_fixed(vulns, p.get("name", "")),
                    location={"file": src_path}, references=list(dict.fromkeys(refs))[:10],
                ))
    return out


@timed
def run_osv(src: Path, out_dir: Path) -> EngineResult:
    res = EngineResult("osv-scanner", ["sca"], version=tool_version(["osv-scanner", "--version"]))
    out = out_dir / "osv.json"
    try:
        run_cmd(["osv-scanner", "scan", "source", "-r", "--allow-no-lockfiles", "--format", "json",
                 "--output-file", str(out), str(src)], settings.engine_timeout_s, ok_codes=(0, 1, 128))
        res.findings = parse_osv(read_json(out, {}), src)
    except EngineError as e:
        res.status, res.error = "failed", str(e)
    return res


# =============================================================================== Trivy
TRIVY_SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "medium"}


def _trivy_cvss(v: dict) -> tuple[str, float | None]:
    cvss = v.get("CVSS") or {}
    for src in ("nvd", "ghsa", "redhat"):
        c = cvss.get(src) or {}
        if c.get("V3Vector"):
            return c["V3Vector"], c.get("V3Score")
    for c in cvss.values():
        if c.get("V40Vector"):
            return c["V40Vector"], c.get("V40Score")
    return "", None


def parse_trivy_vulns(data: dict, root: Path | str = "/", ftype: str = "sca") -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    image = (data or {}).get("ArtifactName", "") if ftype == "image" else ""
    for r in (data or {}).get("Results") or []:
        eco = canonical_ecosystem(r.get("Type", ""))
        target = rel(r.get("Target", ""), root)
        for v in r.get("Vulnerabilities") or []:
            vid = v.get("VulnerabilityID", "")
            ids = sorted({vid, *(v.get("VendorIDs") or [])} - {""})
            vector, score = _trivy_cvss(v)
            name = v.get("PkgName", "")
            out.append(NormalizedFinding(
                type=ftype, engine="trivy", rule_id=canonical_vuln_id(ids), vuln_ids=ids,
                title=v.get("Title") or f"{vid} in {name}", description=(v.get("Description") or "")[:5000],
                severity=TRIVY_SEV.get(v.get("Severity", ""), "medium"), cvss_score=score, cvss_vector=vector,
                cwe=cwe_list(v.get("CweIDs")), package=canonical_package(eco, name), ecosystem=eco,
                installed_version=v.get("InstalledVersion", ""), fixed_version=v.get("FixedVersion", ""),
                location={"file": target, "image": image} if image else {"file": target},
                references=([v["PrimaryURL"]] if v.get("PrimaryURL") else []) + (v.get("References") or [])[:8],
            ))
    return out


def parse_trivy_config(data: dict, root: Path | str = "/") -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    for r in (data or {}).get("Results") or []:
        target = rel(r.get("Target", ""), root)
        for m in r.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cause = m.get("CauseMetadata") or {}
            code_lines = [ln.get("Content", "") for ln in (cause.get("Code") or {}).get("Lines") or []]
            out.append(NormalizedFinding(
                type="iac", engine="trivy", rule_id=m.get("AVDID") or m.get("ID", ""),
                title=m.get("Title", ""), description=(m.get("Description") or "") + (
                    f"\n\n{m['Message']}" if m.get("Message") else ""),
                severity=TRIVY_SEV.get(m.get("Severity", ""), "medium"),
                location={"file": target, "start_line": cause.get("StartLine"), "end_line": cause.get("EndLine"),
                          "resource": cause.get("Resource", "")},
                evidence={"snippet": snippet(code_lines)} if code_lines else {},
                references=([m["PrimaryURL"]] if m.get("PrimaryURL") else []) + (m.get("References") or [])[:5],
                remediation=m.get("Resolution", ""),
            ))
    return out


def _trivy_base() -> list[str]:
    return ["trivy", "--quiet", "--cache-dir", settings.trivy_cache_dir]


def _trivy_env() -> dict[str, str]:
    # the DB is unpacked through TMPDIR (~1 GB); keep that on the cache volume, not the small tmpfs
    tmp = Path(settings.trivy_cache_dir) / "tmp"
    tmp.mkdir(parents=True, exist_ok=True)
    return engine_env({"TMPDIR": str(tmp)})


@timed
def run_trivy_fs(src: Path, out_dir: Path) -> EngineResult:
    """Dependency vulnerabilities + CycloneDX SBOM from one Trivy pass."""
    res = EngineResult("trivy", ["sca"], version=tool_version(["trivy", "--version"]))
    out, sbom = out_dir / "trivy-fs.json", out_dir / "sbom.cdx.json"
    try:
        run_cmd([*_trivy_base(), "fs", "--scanners", "vuln", "--list-all-pkgs", "--format", "json",
                 "--skip-java-db-update", "--output", str(out), str(src)], settings.engine_timeout_s, env=_trivy_env())
        data = read_json(out, {})
        res.findings = parse_trivy_vulns(data, src, "sca")
        run_cmd([*_trivy_base(), "convert", "--format", "cyclonedx", "--output", str(sbom), str(out)], 120, env=_trivy_env())
        res.sbom = read_json(sbom)
    except EngineError as e:
        res.status, res.error = "failed", str(e)
    return res


@timed
def run_trivy_config(src: Path, out_dir: Path) -> EngineResult:
    res = EngineResult("trivy-config", ["iac"], version=tool_version(["trivy", "--version"]))
    out = out_dir / "trivy-config.json"
    try:
        run_cmd([*_trivy_base(), "config", "--format", "json", "--output", str(out), str(src)],
                settings.engine_timeout_s, env=_trivy_env())
        res.findings = parse_trivy_config(read_json(out, {}), src)
    except EngineError as e:
        res.status, res.error = "failed", str(e)
    return res


@timed
def run_trivy_image(ref: str, out_dir: Path) -> EngineResult:
    res = EngineResult("trivy-image", ["image"], version=tool_version(["trivy", "--version"]))
    out, sbom = out_dir / "trivy-image.json", out_dir / "sbom.cdx.json"
    if ref.startswith("-") or any(c.isspace() for c in ref):
        res.status, res.error = "failed", "Invalid image reference"
        return res
    try:
        run_cmd([*_trivy_base(), "image", "--image-src", "remote", "--scanners", "vuln", "--list-all-pkgs",
                 "--skip-java-db-update", "--format", "json", "--output", str(out), "--", ref],
                settings.engine_timeout_s, env=_trivy_env())
        data = read_json(out, {})
        res.findings = parse_trivy_vulns(data, "/", "image")
        run_cmd([*_trivy_base(), "convert", "--format", "cyclonedx", "--output", str(sbom), str(out)], 120, env=_trivy_env())
        res.sbom = read_json(sbom)
    except EngineError as e:
        res.status, res.error = "failed", str(e)
    return res


# =============================================================================== Gitleaks
def parse_gitleaks(data: list, root: Path | str = "/") -> list[NormalizedFinding]:
    """The raw secret is used only to compute a hash and a 4-char preview, then dropped."""
    out: list[NormalizedFinding] = []
    for leak in data or []:
        secret = leak.get("Secret") or ""
        file = rel(leak.get("File", ""), root)
        sha = hashlib.sha256(secret.encode()).hexdigest() if secret else (leak.get("Fingerprint") or "")
        match = leak.get("Match") or ""
        if secret:
            match = match.replace(secret, secret[:4] + "****REDACTED****")
        loc = {"file": file, "start_line": leak.get("StartLine"), "end_line": leak.get("EndLine")}
        if leak.get("Commit"):
            loc["commit"] = leak["Commit"]
        out.append(NormalizedFinding(
            type="secret", engine="gitleaks", rule_id=leak.get("RuleID", "generic-secret"),
            title=f"Exposed secret: {leak.get('Description') or leak.get('RuleID')}",
            description="A credential-like value is committed to the repository. Anyone with read access to the "
                        "code or its history can use it.",
            severity="high", cwe=["CWE-798"], location=loc,
            evidence={"secret_hash": sha, "secret_preview": (secret[:4] + "…") if secret else "",
                      "snippet": redact(match)[:500], "entropy": leak.get("Entropy")},
            remediation="Revoke and rotate this credential now, then remove it from the code. Removing it from the "
                        "latest commit is not enough while it remains in git history.",
        ))
    return out


@timed
def run_gitleaks(src: Path, out_dir: Path, history: bool = False) -> EngineResult:
    res = EngineResult("gitleaks", ["secret"], version=tool_version(["gitleaks", "version"]))
    out = out_dir / "gitleaks.json"
    mode = "git" if history and (src / ".git").exists() else "dir"
    try:
        run_cmd(["gitleaks", mode, str(src), "--report-format", "json", "--report-path", str(out), "--no-banner",
                 "--exit-code", "0", "--max-target-megabytes", "5", "--log-level", "error"], settings.engine_timeout_s)
        res.findings = parse_gitleaks(read_json(out, []), src)
    except EngineError as e:
        res.status, res.error = "failed", str(e)
    finally:
        out.unlink(missing_ok=True)  # contains raw secrets
    return res


# =============================================================================== Opengrep
OPENGREP_SEV = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "CRITICAL": "critical", "HIGH": "high",
                "MEDIUM": "medium", "LOW": "low"}


def parse_opengrep(data: dict, root: Path | str = "/", rules_prefix: str = "") -> list[NormalizedFinding]:
    out: list[NormalizedFinding] = []
    root_p = Path(root)
    for r in (data or {}).get("results") or []:
        extra = r.get("extra") or {}
        meta = extra.get("metadata") or {}
        rule = r.get("check_id", "")
        if rules_prefix and rule.startswith(rules_prefix):
            rule = rule[len(rules_prefix):]
        path = rel(r.get("path", ""), root)
        start, end = (r.get("start") or {}).get("line", 0), (r.get("end") or {}).get("line", 0)
        lines = extra.get("lines") or ""
        if not lines or lines == "requires login":
            lines = read_snippet(root_p, path, start, end) if root_p.exists() else ""
        sev = OPENGREP_SEV.get(str(meta.get("impact") or "").upper()) if meta.get("impact") else None
        refs = meta.get("references") or []
        if isinstance(refs, str):
            refs = [refs]
        out.append(NormalizedFinding(
            type="sast", engine="opengrep", rule_id=rule[:300],
            title=(extra.get("message") or rule).split("\n")[0][:300], description=extra.get("message", ""),
            severity=sev or OPENGREP_SEV.get(str(extra.get("severity", "")).upper(), "medium"),
            cwe=cwe_list(meta.get("cwe") if isinstance(meta.get("cwe"), list) else [meta.get("cwe")]),
            location={"file": path, "start_line": start, "end_line": end},
            evidence={"snippet": snippet(lines), "confidence": meta.get("confidence", "")},
            references=[str(x) for x in refs][:5], remediation=extra.get("fix", "") or "",
        ))
    return out


def rules_prefix_for(rules_dir: str) -> str:
    return rules_dir.strip("/").replace("/", ".") + "."


@timed
def run_opengrep(src: Path, out_dir: Path) -> EngineResult:
    res = EngineResult("opengrep", ["sast"], version=tool_version(["opengrep", "--version"]))
    out = out_dir / "opengrep.json"
    rules = settings.rules_dir
    if not Path(rules).exists():
        res.status, res.error = "skipped", f"rules directory {rules} not found"
        return res
    try:
        run_cmd(["opengrep", "scan", "--config", rules, "--json", "--output", str(out), "--quiet", "--timeout", "30",
                 "--max-target-bytes", "1000000", "--disable-version-check", str(src)],
                settings.engine_timeout_s, ok_codes=(0, 1), env=engine_env({"OPENGREP_SEND_METRICS": "off",
                                                                         "SEMGREP_SEND_METRICS": "off"}))
        res.findings = parse_opengrep(read_json(out, {}), src, rules_prefix_for(rules))
    except EngineError as e:
        res.status, res.error = "failed", str(e)
    return res
