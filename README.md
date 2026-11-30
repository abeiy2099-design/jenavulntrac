# JenaVulnTrac

**Open-source vulnerability management and application security for developers.**
JenaVulnTrac runs the open-source scanners you'd pick yourself, merges what they find, drops the duplicates,
and orders the rest by real exploitation risk, so you know what to fix first and by when.

[Live demo](https://vulntrac.jenatechs.us/demo) · [Self-host in 5 minutes](docs/SELF_HOSTING.md) ·
[Requirements](docs/PRD.md) · [Technical design](docs/TECHNICAL_DESIGN.md) · [Threat model](docs/THREAT_MODEL.md)

![Dashboard](docs/screenshots/dashboard-dark.png)

## Why it exists

Small teams run three or four free scanners, get hundreds of results in four formats, and stop reading them.
The commercial tools that fix this charge per developer and send your code to their cloud. JenaVulnTrac gives
you the same workflow on a 2 vCPU / 4 GB server.

On the bundled sample app, five engines report **253 raw results**. JenaVulnTrac turns them into **130 tracked
findings** and ranks them. On a real public repo ([snyk-labs/nodejs-goof](https://github.com/snyk-labs/nodejs-goof))
it turned **573 raw results into 257 findings and 114 upgrade actions** in about a minute.

## What it does

| | Engine | Notes |
|---|---|---|
| **Dependencies (SCA)** | OSV-Scanner + Trivy | Both run. The same CVE reported by both tools becomes one finding with two sources. CycloneDX SBOM per scan. |
| **Secrets** | Gitleaks | Working tree or full git history. Only a SHA-256 hash and the first 4 characters are stored. |
| **Code (SAST)** | Opengrep | ~800 security rules for 8 languages plus our own. Rules that flag the same line for the same CWE are merged. |
| **Infrastructure as code** | Trivy | Terraform, Kubernetes, Dockerfile, Helm, CloudFormation. |
| **Containers** | Trivy | Public images, scanned remotely without Docker. |
| **Live websites (DAST)** | OWASP ZAP | Passive baseline only, and only for domains verified by DNS TXT record. Optional add-on. |
| **Imports** | SARIF, CycloneDX/VEX, native JSON | Bring CodeQL, Semgrep, Snyk or anything that speaks SARIF into the same queue. |

Then:

- **Deduplication that survives edits.** A finding's identity is the issue, not its line number, so moving code
  doesn't create a "new" vulnerability, and a missing finding in a complete scan is auto-closed as fixed (and re-opened if it comes back).
- **Priority with a reason.** Every finding gets P0–P4 and a fix-by date from a decision table modeled on
  [CISA BOD 26-04](docs/TECHNICAL_DESIGN.md#7-prioritization-and-sla-fr-44--fr-46): internet exposure, CISA KEV, whether
  exploitation can be automated (CVSS vector, FIRST EPSS), and technical impact. You see the reason in plain words:
  *"P1: in CISA KEV · internet-facing · EPSS 85% chance of exploitation in 30 days → fix within 3 days."*
- **A fix plan.** Many CVEs in one package become one line: *upgrade lodash 4.17.10 → 4.18.0 fixes 8*.
- **Triage workflow.** Confirm, mark false positive, or accept the risk with a mandatory expiry date (it re-opens by itself).
  Comments, owners, bulk actions, ignore rules (or a `.jvtignore` file), and an append-only audit log.
- **Optional AI assistant.** Bring your own Claude key or a local Ollama model to explain a finding, draft a fix, or flag a
  likely false positive. Structured output only, it never changes state, and secret values are never sent.
- **Developer workflow.** `jvt` CLI and a GitHub Action that fail the build on P0/P1 or leaked secrets. CSV, SARIF and VEX export.
- **Teams.** Organizations, roles (owner/admin/member/viewer), API tokens, TOTP two-factor, GitHub sign-in, webhooks and email alerts.

![Finding detail](docs/screenshots/finding-dark.png)

## Quick start (self-hosted)

```bash
git clone https://github.com/abeiy2099-design/jenavulntrac && cd jenavulntrac/deploy
cp .env.example .env        # fill in the three secrets (commands are in the file)
docker compose up -d        # add --profile dast for the website scanner
docker compose exec api jvt-admin create-admin you@example.com
open http://localhost:8080
```

Optional: `docker compose exec api jvt-admin seed-demo` loads the read-only demo organization. Full guide: [docs/SELF_HOSTING.md](docs/SELF_HOSTING.md).

## Scan from CI

```yaml
- name: JenaVulnTrac
  uses: abeiy2099-design/jenavulntrac/action@v1.0.0
  with:
    url: https://vulntrac.jenatechs.us
    token: ${{ secrets.JVT_TOKEN }}
    project: <project-id>
    fail-on: p0,p1,secret
```

Or anywhere with Docker:

```bash
docker run --rm -v "$PWD:/src" -e JVT_URL -e JVT_TOKEN ghcr.io/abeiy2099-design/jenavulntrac:1.0.0 \
  jvt scan /src --project <project-id> --fail-on p0,p1,secret
```

Exit codes: `0` pass, `1` policy failed, `2` error. Without `--project` it scans offline and estimates priority from severity.

## Architecture

```mermaid
flowchart LR
  B[Browser - React SPA] --> P[Caddy: TLS, CSP, static]
  C[jvt CLI / GitHub Action] --> P
  P --> A[api - FastAPI]
  A <--> DB[(Postgres: data + job queue)]
  W[worker: OSV-Scanner, Trivy, Gitleaks, Opengrep] <--> DB
  W --> Z[ZAP - optional]
  W --> F[OSV.dev · FIRST EPSS · CISA KEV]
  A --> L[Claude or Ollama - optional]
```

Four containers, no Redis: Postgres is also the job queue (`FOR UPDATE SKIP LOCKED` + `LISTEN/NOTIFY`).
Details in [docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md).

## Security design

A security tool has to hold itself to a higher bar. The full list is in the [threat model](docs/THREAT_MODEL.md); the short version:

- **Scanned code never runs.** Shallow clone with git hooks disabled, no `npm install`, no builds, deleted after the scan.
  The worker is non-root, read-only, has all Linux capabilities dropped, and never gets the Docker socket.
- **Pinned supply chain.** Every scanner binary is pinned by version *and* SHA-256, base images by digest. This came
  straight from the [March 2026 Trivy compromise](https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23) (CVE-2026-33634).
- **SSRF guard.** Repo URLs, webhooks and website targets must resolve only to public IPs; private, link-local and
  cloud-metadata addresses are refused. Website scans also need DNS proof of ownership.
- **Tenant isolation is tested.** A test calls every object route as a user from another organization and expects 404,
  and fails CI if a new route isn't on the list.
- **Accounts.** Argon2id passwords, server-side sessions in `__Host-` cookies, CSRF tokens, TOTP with recovery codes,
  hashed and scoped API tokens, rate limits, and an append-only audit log. AI keys, webhook URLs and TOTP secrets are encrypted at rest.
- **Strict CSP.** `script-src 'self'`, no inline scripts, fonts self-hosted, no third-party trackers.

## Development

```bash
# backend tests (150+, including a real end-to-end scan) run inside the worker image
docker compose -f deploy/docker-compose.yml run --rm --no-deps -v "$PWD/backend:/src" -w /src \
  -e PYTHONPATH=/src worker python -m pytest -q
# frontend
cd web && npm ci && npm run dev    # proxies /api to localhost:8080
```

Layout: `backend/` (API, worker, CLI, tests) · `web/` (React + Vite + Tailwind) · `rules/` (SAST rules and their
licenses) · `examples/vulnerable-app/` (intentionally vulnerable sample) · `deploy/` (Compose) · `action/` (GitHub Action) · `docs/`.

## Roadmap

Private GitHub repos via a GitHub App · PR comments with only new findings · Jira/Linear sync · reachability analysis ·
authenticated DAST · SSO (OIDC/SAML).

## License

Apache-2.0. JenaVulnTrac runs third-party engines under their own licenses (see [NOTICE](NOTICE)). The bundled
Opengrep community rules are LGPL-2.1 with the Commons Clause, which forbids selling a service built on them; see
[rules/LICENSES.md](rules/LICENSES.md) for what that means and how to build without them.

Built by [JENA Tech and Sport Consulting LLC](https://jenatechs.us), Katy, Texas.
