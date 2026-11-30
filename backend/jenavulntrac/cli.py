"""`jvt` - scan locally or in CI, upload results, and fail the build on policy.

  jvt scan [PATH] [--project ID] [--types sca,secret,sast,iac] [--fail-on p0,p1,secret] [--output FILE]
  jvt import FILE --project ID --format sarif|cyclonedx|trivy|osv|gitleaks|opengrep|zap
  jvt check --project ID --fail-on p1

Auth: JVT_URL (e.g. https://vulntrac.jenatechs.us) and JVT_TOKEN (Settings → API tokens).
Exit codes: 0 = pass, 1 = policy failed, 2 = error.
"""

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

import httpx

PRIO = ["P0", "P1", "P2", "P3", "P4"]
SEV_TO_PRIO = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P4"}


def _client() -> httpx.Client:
    url, token = os.environ.get("JVT_URL", "").rstrip("/"), os.environ.get("JVT_TOKEN", "")
    if not url or not token:
        sys.exit("Set JVT_URL and JVT_TOKEN (create a token in Settings → API tokens).")
    return httpx.Client(base_url=f"{url}/api/v1", headers={"Authorization": f"Bearer {token}"}, timeout=300)


def _fail_check(items: list[dict], fail_on: list[str]) -> list[dict]:
    bad = []
    for it in items:
        if "secret" in fail_on and it.get("type") == "secret":
            bad.append(it)
        elif it.get("priority", "").lower() in fail_on:
            bad.append(it)
    return bad


def _report(items: list[dict], title: str) -> None:
    print(f"\n{title}")
    for it in items[:50]:
        loc = (it.get("location") or {}).get("file") or (it.get("location") or {}).get("url") or ""
        print(f"  [{it.get('priority', '?')}] {it.get('title', '')[:90]}  {loc}")
    if len(items) > 50:
        print(f"  ... and {len(items) - 50} more")


def cmd_scan(a) -> int:
    from .scanners.engines import run_gitleaks, run_opengrep, run_osv, run_trivy_config, run_trivy_fs

    src = Path(a.path).resolve()
    if not src.is_dir():
        sys.exit(f"{src} is not a directory")
    types = set(a.types.split(","))
    runs = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        if "sca" in types:
            runs += [run_osv(src, out), run_trivy_fs(src, out)]
        if "iac" in types:
            runs.append(run_trivy_config(src, out))
        if "secret" in types:
            runs.append(run_gitleaks(src, out))
        if "sast" in types:
            runs.append(run_opengrep(src, out))
    for r in runs:
        status = "ok" if r.status == "ok" else f"{r.status}: {r.error[:200]}"
        print(f"{r.engine:14} {len(r.findings):5} findings  {r.duration_s:6.1f}s  {status}")
    findings = [f.model_dump() for r in runs for f in r.findings]
    if a.output:
        Path(a.output).write_text(json.dumps({"findings": findings}, indent=1), encoding="utf-8")
    fail_on = [x.strip().lower() for x in a.fail_on.split(",") if x.strip()]
    if a.project:
        with _client() as c:
            payload = json.dumps({"findings": findings}).encode()
            r = c.post(f"/projects/{a.project}/imports", data={"format": "jvt", "label": a.label},
                       files={"file": ("jvt.json", payload, "application/json")})
            if r.status_code >= 400:
                print(f"Upload failed ({r.status_code}): {r.text[:500]}", file=sys.stderr)
                return 2
            scan = r.json()
            print(f"\nUploaded. New: {scan['stats'].get('new', 0)}, fixed: {scan['stats'].get('fixed', 0)}, "
                  f"open by priority: {scan['stats'].get('by_priority', {})}")
            items = c.get(f"/projects/{a.project}/findings", params={"limit": 500}).json()["items"]
    else:  # offline: estimate priority from severity (no KEV/EPSS context)
        items = [f | {"priority": "P1" if f["type"] == "secret" else SEV_TO_PRIO[f["severity"]]} for f in findings]
    if any(r.status == "failed" for r in runs) and a.strict:
        print("An engine failed and --strict is set", file=sys.stderr)
        return 2
    bad = _fail_check(items, fail_on)
    if bad:
        _report(bad, f"Policy failed: {len(bad)} findings match --fail-on {a.fail_on}")
        return 1
    print("\nPolicy passed.")
    return 0


def cmd_import(a) -> int:
    with _client() as c, open(a.file, "rb") as fh:
        r = c.post(f"/projects/{a.project}/imports", data={"format": a.format, "label": a.label or a.format},
                   files={"file": (Path(a.file).name, fh, "application/json")})
    if r.status_code >= 400:
        print(f"Import failed ({r.status_code}): {r.text[:500]}", file=sys.stderr)
        return 2
    print(json.dumps(r.json()["stats"], indent=1))
    return 0


def cmd_check(a) -> int:
    fail_on = [x.strip().lower() for x in a.fail_on.split(",") if x.strip()]
    with _client() as c:
        items = c.get(f"/projects/{a.project}/findings", params={"limit": 500}).json()["items"]
    bad = _fail_check(items, fail_on)
    if bad:
        _report(bad, f"Policy failed: {len(bad)} open findings match --fail-on {a.fail_on}")
        return 1
    print(f"Policy passed ({len(items)} open findings, none match {a.fail_on}).")
    return 0


def main() -> None:
    ap = argparse.ArgumentParser(prog="jvt", description="JenaVulnTrac CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan a directory with the bundled engines")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("--project", help="upload results to this project id")
    s.add_argument("--types", default="sca,secret,sast,iac")
    s.add_argument("--fail-on", default="p0,p1,secret")
    s.add_argument("--label", default="ci")
    s.add_argument("--output", help="also write normalized findings JSON here")
    s.add_argument("--strict", action="store_true", help="exit 2 if any engine fails")
    i = sub.add_parser("import", help="import another tool's results")
    i.add_argument("file")
    i.add_argument("--project", required=True)
    i.add_argument("--format", required=True)
    i.add_argument("--label", default="")
    c = sub.add_parser("check", help="fail if open findings match a policy")
    c.add_argument("--project", required=True)
    c.add_argument("--fail-on", default="p0,p1,secret")
    a = ap.parse_args()
    try:
        code = {"scan": cmd_scan, "import": cmd_import, "check": cmd_check}[a.cmd](a)
    except httpx.HTTPError as e:
        print(f"Network error: {e}", file=sys.stderr)
        code = 2
    sys.exit(code)


if __name__ == "__main__":
    main()
