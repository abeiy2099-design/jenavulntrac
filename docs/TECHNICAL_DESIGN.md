# JenaVulnTrac — Technical Design Document

**Status:** Draft v1.0 · 2026-11-29
**Companion doc:** [PRD.md](./PRD.md). Requirement IDs (FR-xx, NFR-xx) refer to it.

---

## 1. Design principles

1. **Run proven engines, own the brain.** We don't write scanners. We orchestrate Trivy, OSV-Scanner, Gitleaks,
   Opengrep and ZAP, and put our effort into normalization, deduplication, prioritization and workflow.
2. **Never execute scanned code.** Every scan is static except DAST, which only sends HTTP to a verified domain.
3. **Few moving parts.** Four core containers. Postgres is the database *and* the job queue. No Redis, no Celery,
   no Kubernetes.
4. **Pin everything.** Images by digest, binaries by SHA-256, Actions by commit SHA (lesson from CVE-2026-33634).
5. **Explain every number.** Priority and fix-by date always carry a reason a developer can read.

## 2. Architecture

```mermaid
flowchart LR
  subgraph Clients
    B[Browser - React SPA]
    C[jvt CLI / GitHub Action]
  end
  subgraph Host["Server 1 (docker compose)"]
    P[Reverse proxy - TLS]
    A[api - FastAPI]
    W[worker - Python + scanner binaries]
    DB[(Postgres 17<br/>data + job queue)]
    Z[zap - optional profile]
  end
  subgraph Feeds["Public feeds (egress)"]
    OSV[OSV.dev API]
    EPSS[FIRST EPSS CSV]
    KEV[CISA KEV JSON]
    TDB[Trivy DB - ghcr]
    GH[GitHub API / Git hosts]
  end
  LLM[Claude API or Ollama - optional, BYOK]

  B -->|HTTPS| P --> A
  C -->|HTTPS + API token| P
  A <--> DB
  W <--> DB
  W --> GH
  W --> OSV & TDB
  W -->|daily sync| EPSS & KEV
  W -->|ZAP API, internal net| Z
  Z -->|egress guarded| Internet((verified domain))
  A -->|explain / fix| LLM
```

### Components

| Service | Tech | Role | Memory limit |
|---|---|---|---|
| `web` | React 19 + Vite + TypeScript, Tailwind, shadcn/ui, TanStack Query/Router, `motion` | SPA, built to static files and served by the proxy | — (static) |
| `api` | Python 3.13, FastAPI, Pydantic v2, SQLAlchemy 2 (async), Alembic | REST API, auth, authz, enqueueing jobs, AI calls | 384 MB |
| `worker` | Same Python package + Trivy, OSV-Scanner, Gitleaks, Opengrep binaries | Runs jobs: clone, scan, parse, enrich, dedup, score, notify, feed sync, schedules | 1.5 GB |
| `db` | Postgres 17 | Data, job queue, schedules | 512 MB |
| `zap` (profile `dast`) | `zaproxy/zap-stable` (pinned digest), daemon mode | Passive baseline scans | 1 GB |
| proxy | Existing reverse proxy on Server 1, or bundled Caddy for self-hosters | TLS, rate limits, security headers, static files | 64 MB |

`api` and `worker` are one Python package (`jenavulntrac`) with two entry points, so models, parsers and
scoring are shared and tested once.

## 3. Repository layout

```
jenavulntrac/
├── backend/
│   ├── jenavulntrac/
│   │   ├── api/            # FastAPI routers (auth, orgs, projects, scans, findings, ...)
│   │   ├── core/           # config, security (hashing, tokens, crypto), db session, authz
│   │   ├── models/         # SQLAlchemy models
│   │   ├── schemas/        # Pydantic request/response models
│   │   ├── jobs/           # queue, job handlers, scheduler
│   │   ├── scanners/       # one module per engine: run() + parse() -> NormalizedFinding
│   │   ├── importers/      # SARIF, CycloneDX/VEX, Trivy/Gitleaks/ZAP JSON
│   │   ├── enrich/         # OSV, EPSS, KEV sync + lookup
│   │   ├── risk/           # fingerprinting, dedup, grouping, priority + SLA
│   │   ├── ai/             # provider interface, anthropic.py, ollama.py, prompts
│   │   └── notify/         # email (Resend/SMTP), webhooks
│   ├── migrations/         # Alembic
│   └── tests/              # pytest; fixtures/ holds real scanner outputs
├── web/                    # React app
├── cli/                    # `jvt` (Python, published to PyPI as jenavulntrac-cli)
├── action/                 # GitHub Action (Docker, pinned digest)
├── rules/                  # bundled Opengrep rules + LICENSES.md (license per pack)
├── examples/vulnerable-app # tiny intentionally vulnerable repo for tests and the demo
├── deploy/
│   ├── docker-compose.yml
│   ├── Caddyfile
│   └── .env.example
├── docs/                   # PRD, this doc, threat model, self-hosting, API, CLI
├── .github/workflows/      # CI (SHA-pinned), release (cosign + SBOM + provenance)
├── SECURITY.md  CONTRIBUTING.md  LICENSE (Apache-2.0)  README.md
```

## 4. Data model

All tenant-owned tables carry `org_id` (NOT NULL, indexed). IDs are UUIDv7 (sortable). Timestamps are `timestamptz`.

| Table | Key columns | Notes |
|---|---|---|
| `users` | id, email (citext, unique), password_hash (argon2id, nullable for OAuth), github_id, totp_secret_enc, email_verified_at, is_instance_admin | |
| `recovery_codes` | user_id, code_hash, used_at | 10 per user, hashed |
| `sessions` | id (random 256-bit, stored hashed), user_id, created_at, last_seen_at, ip, user_agent, mfa_passed | Server-side sessions, revocable |
| `orgs` | id, name, slug, is_demo, limits (jsonb), sla_policy (jsonb) | |
| `memberships` | org_id, user_id, role (owner/admin/member/viewer) | |
| `api_tokens` | id, user_id, org_id, name, prefix, token_hash (SHA-256), scopes[], expires_at, last_used_at | Format `jvt_<prefix>_<secret>`, shown once |
| `projects` | id, org_id, name, internet_facing (bool), criticality, tags[] | |
| `targets` | id, project_id, org_id, kind (repo/upload/image/website), ref (url/image), branch, github_installation_id, schedule (cron) | |
| `domain_verifications` | id, org_id, domain, token, verified_at, last_checked_at | TXT `_jenavulntrac.<domain>` |
| `scans` | id, target_id, org_id, status, trigger (manual/schedule/ci/import), commit_sha, started_at, finished_at, scanner_runs (jsonb: per-engine status, version, duration, error), is_complete | `is_complete` gates auto-close |
| `jobs` | id, kind, payload (jsonb), status, run_at, attempts, max_attempts, locked_by, locked_until, last_error | The queue |
| `findings` | id, org_id, project_id, fingerprint (unique per project), type (sca/secret/sast/iac/image/dast), rule_id, vuln_ids[] (CVE/GHSA), title, severity, cvss_score, cvss_vector, cwe[], package (purl), installed_version, fixed_version, location (jsonb), evidence (jsonb, redacted), sources[] (engines), state, state_reason, owner_id, risk_accepted_until, priority, priority_reason, due_at, first_seen_scan, last_seen_scan, first_seen_at, last_seen_at, fixed_at, group_key, ai_summary (jsonb) | One row per unique issue |
| `finding_occurrences` | finding_id, scan_id, location (jsonb) | Which scans saw it. Kept for 90 days. |
| `finding_events` | finding_id, actor_id, kind (state/comment/assign/auto), from, to, reason, created_at | Triage history |
| `ignore_rules` | id, org_id, project_id (nullable = org-wide), match (jsonb: path_glob, rule_id, purl, vuln_id), reason, expires_at, created_by | |
| `sbom_components` | scan_id, purl, name, version, ecosystem, licenses[], direct (bool) | Also stored as a CycloneDX file |
| `vuln_intel` | vuln_id (PK), aliases[], cvss (jsonb), epss, epss_percentile, epss_date, in_kev, kev_ransomware, kev_date_added, cwe[], updated_at | Shared, not tenant data |
| `ai_providers` | org_id, kind (anthropic/ollama), model, base_url, api_key_enc | Key encrypted (see §10.4) |
| `notification_channels` | org_id, kind (email/slack/discord/webhook), config_enc, events[] | |
| `audit_log` | id, org_id, actor_id, action, target_type, target_id, ip, metadata (jsonb), created_at | Append-only (no UPDATE/DELETE grant for the app role) |

## 5. Scan pipeline

```mermaid
sequenceDiagram
  participant U as User / CLI
  participant A as api
  participant Q as jobs (Postgres)
  participant W as worker
  U->>A: POST /projects/{id}/scans
  A->>A: authz + quota check
  A->>Q: insert scan(status=queued) + job(kind=scan)
  W->>Q: SELECT ... FOR UPDATE SKIP LOCKED
  W->>W: fetch source into tmpfs workdir
  par engines in parallel (bounded)
    W->>W: osv-scanner / trivy fs (SCA + SBOM)
    W->>W: gitleaks
    W->>W: opengrep
    W->>W: trivy config (IaC)
  end
  W->>W: parse -> NormalizedFinding[]
  W->>W: enrich (vuln_intel), fingerprint, merge, group
  W->>W: apply ignore rules, score priority + due date
  W->>Q: upsert findings, occurrences; auto-close if complete
  W->>W: wipe workdir; enqueue notify job
  A-->>U: live status via SSE /scans/{id}/events
```

### 5.1 Job queue
- Claim: `UPDATE jobs SET status='running', locked_by=$w, locked_until=now()+'15 min' WHERE id = (SELECT id FROM jobs
  WHERE status='queued' AND run_at<=now() ORDER BY run_at FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING *`.
- Wake-up via `LISTEN/NOTIFY` with a 5 s poll fallback.
- Retries with exponential backoff (max 3). Stale `locked_until` jobs are re-queued by the scheduler loop.
- Concurrency: `WORKER_CONCURRENCY` (demo: 1). Engines inside a scan run with a semaphore of 2.
- Scheduler: one loop in the worker that enqueues due target schedules, daily feed sync (EPSS 06:00 UTC, KEV
  hourly), risk-acceptance expiry, SLA-breach notifications and data-retention cleanup. A Postgres advisory lock
  makes sure only one worker runs it.

### 5.2 Fetching source safely (NFR-04)
```
git -c core.hooksPath=/dev/null -c protocol.allow=never -c protocol.https.allow=always \
    -c submodule.recurse=false clone --depth 1 --single-branch --no-tags [--branch B] URL /work/src
```
- Env: `GIT_TERMINAL_PROMPT=0`, `GIT_LFS_SKIP_SMUDGE=1`, `GIT_CONFIG_NOSYSTEM=1`, `HOME=/work/home`.
- Host allowlist on the demo (github.com, gitlab.com, bitbucket.org). The URL host resolves to a public IP (§10.3).
- Size cap: abort when `/work` exceeds `MAX_REPO_MB` (tmpfs size limit enforces it too).
- Full history only when the user opts into history secret scanning (`--depth` removed, still capped).
- Zip upload: stream to disk with a size cap, reject absolute paths, `..` segments and symlinks (zip-slip), cap
  file count and uncompressed size (zip-bomb).
- Private GitHub repos: short-lived installation token from the GitHub App, passed through `GIT_ASKPASS`, never
  written to disk or logs.

### 5.3 Engines

| Engine | Command (simplified) | Output parsed | Type |
|---|---|---|---|
| OSV-Scanner v2 | `osv-scanner scan source -r --format json /work/src` | JSON | sca |
| Trivy | `trivy fs --scanners vuln --format cyclonedx` (SBOM) and `--format json` (vulns), `--skip-db-update` (DB refreshed by sync job) | CycloneDX + JSON | sca, sbom |
| Trivy | `trivy config --format json /work/src` | JSON | iac |
| Trivy | `trivy image --format json <ref>` (with `--platform linux/amd64`, size check first) | JSON | image |
| Gitleaks | `gitleaks dir /work/src --report-format json --redact=100` (or `git` mode for history) | JSON | secret |
| Opengrep | `opengrep scan --config /rules --json --metrics=off --timeout 30 /work/src` | JSON | sast |
| ZAP | API: spider (passive, depth 3, 5 min) + passive scan, alerts via `/JSON/core/view/alerts` | JSON | dast |

- Each engine runs as a subprocess with `timeout`, `ulimit -v`, a separate output file and no inherited secrets in
  its environment. Exit code, stderr tail, version and duration go into `scans.scanner_runs`.
- Gitleaks runs with `--redact=100`. The worker reads the raw match only to compute
  `sha256(secret)` and `secret[:4]`, then discards it (FR-22).
- **Rules:** `rules/` bundles **opengrep/opengrep-rules** (LGPL-2.1 **with the Commons Clause**, fork of semgrep-rules from 2024-12-13; security rules only) for
  the main languages (JS/TS, Python, Go, Java, PHP, Ruby, C#), plus our own rules (Apache-2.0). Semgrep registry
  rules are never downloaded or bundled (D6). `rules/LICENSES.md` records the license of each pack.

### 5.4 Normalized finding (internal contract)

```python
class NormalizedFinding(BaseModel):
    type: Literal["sca", "secret", "sast", "iac", "image", "dast"]
    engine: str                    # "trivy", "osv-scanner", ...
    rule_id: str                   # CVE/GHSA for sca, rule id otherwise
    vuln_ids: list[str] = []       # all aliases: CVE-..., GHSA-..., OSV ids
    title: str
    severity: Literal["critical", "high", "medium", "low", "info"]
    cvss_vector: str | None = None
    cwe: list[str] = []
    package: str | None = None     # purl, e.g. pkg:npm/lodash@4.17.15
    installed_version: str | None = None
    fixed_version: str | None = None
    location: Location             # file, start_line, end_line | url, method, param | resource
    evidence: dict = {}            # snippet (<=10 lines, secrets redacted), request/response excerpts
    references: list[str] = []
    raw_fingerprint: str | None = None  # engine-provided fingerprint if any
```

Every parser has tests against real, committed sample outputs in `tests/fixtures/<engine>/`.

## 6. Deduplication and grouping (FR-41 – FR-43)

The fingerprint identifies **the issue**, not its exact position, so findings survive line shifts and re-scans.

| Type | Fingerprint = `sha256(project_id ‖ …)` |
|---|---|
| sca | `ecosystem ‖ package name ‖ canonical vuln id` (lowest CVE alias, else GHSA, else OSV id) |
| image | `image repo (no tag) ‖ package ‖ canonical vuln id` |
| secret | `rule_id ‖ file path ‖ sha256(secret)` |
| sast | `rule_id ‖ file path ‖ normalized code line` (whitespace collapsed, digits in literals kept). On collision within a file, add an occurrence index. |
| iac | `check id ‖ file path ‖ resource address` |
| dast | `plugin id ‖ host ‖ path template (ids → `{id}`) ‖ param` |

- **Across scans:** upsert by `(project_id, fingerprint)`. Update `last_seen_*` and location. Re-open if it
  was Fixed.
- **Across engines:** same fingerprint from OSV-Scanner and Trivy → one finding, `sources = [osv-scanner, trivy]`.
  Severity takes the higher value. Alias sets merge using OSV `aliases`.
- **Auto-close (FR-47):** after a scan with `is_complete = true` (every engine for that type succeeded), open
  findings of those types not seen in this scan become Fixed (`finding_events.kind = auto`).
  Partial scans never auto-close.
- **Grouping (FR-43):** `group_key = purl name ‖ minimal fixed version that resolves all open CVEs` for that
  package. The UI shows "Upgrade lodash 4.17.15 → 4.17.21 (fixes 6)".
- **Noise metric (G2):** `1 − (unique open groups ÷ raw engine results)` is recorded per scan and shown in the scan summary.

## 7. Prioritization and SLA (FR-44 – FR-46)

### 7.1 Inputs
| Input | Source | Rule |
|---|---|---|
| `exposed` | Project flag `internet_facing`. DAST findings are always exposed. | |
| `in_kev` | CISA KEV JSON, synced hourly | Vuln id or any alias in KEV |
| `automatable` | SSVC-style heuristic | CVSS `AV:N` and `PR:N` and `UI:N`; **or** EPSS ≥ 0.10; **or** KEV with `knownRansomwareCampaignUse = Known`. Leaked secrets of a live credential type are always automatable. |
| `impact_total` | CVSS + CWE | Total if C, I and A are all High, or CWE is in the "total control" set (RCE / command injection / deserialization / auth bypass: CWE-77, 78, 94, 502, 287, 306, 434, 89 with stacked queries ...). Otherwise Partial. |
| non-CVE findings | SAST / IaC / DAST | Mapped from engine severity + CWE through the same table, with `in_kev = false` |

### 7.2 Decision table (default policy, after CISA BOD 26-04)

Covers all 16 combinations, matching the BOD 26-04 deadlines.

| Exposed | KEV | Automatable | Impact | Priority | Fix within |
|---|---|---|---|---|---|
| yes | yes | yes / no | total | **P0** | 3 days + check for compromise |
| no | yes | yes | total | **P0** | 3 days + check for compromise |
| yes | yes | yes | partial | **P1** | 3 days |
| yes | no | yes | total | **P1** | 3 days |
| yes | yes | no | partial | **P2** | 14 days |
| no | yes | yes | partial | **P2** | 14 days |
| no | yes | no | total / partial | **P2** | 14 days |
| yes | no | yes | partial | **P2** | 14 days |
| yes | no | no | total | **P2** | 14 days |
| yes | no | no | partial | **P3** | 60 days |
| no | no | yes | total / partial | **P3** | 60 days |
| no | no | no | total / partial | **P4** | next planned upgrade (no due date) |

- Verified/valid secrets are always **P1** (rotate within 3 days) whatever the exposure.
- `priority_reason` is generated from the matched row, e.g. *"In CISA KEV · internet-facing · network exploitable
  without auth → fix within 3 days."*
- `due_at = first_seen_at + days`. Admins can edit the days per priority (FR-46). The table logic is fixed in v1.
- EPSS is shown and used as a tie-breaker inside a priority (sort by `epss desc, cvss desc`).
- The full table lives in `risk/policy.py` as data with a unit test per row.

### 7.3 Feeds
| Feed | URL | Cadence | Storage |
|---|---|---|---|
| KEV | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | hourly, ETag | `vuln_intel.in_kev` |
| EPSS | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` (bulk file); `api.first.org/data/v1/epss` for single lookups | daily | `vuln_intel.epss*` |
| OSV | `https://api.osv.dev/v1/querybatch`, `/v1/vulns/{id}` | per scan (cached 24 h) | aliases, CWE, fixed versions |
| Trivy DB | `ghcr.io/aquasecurity/trivy-db` (pinned Trivy version) | every 12 h | worker volume |

Exact feed URLs are verified at build time (M2) and set in config, so a moved file is a config change, not a code change.

## 8. API

REST under `/api/v1`, JSON, OpenAPI generated by FastAPI at `/api/docs` (disabled in prod for anonymous users).
Cursor pagination (`?cursor=&limit=`, max 200). Errors follow RFC 9457 problem+json.

| Area | Endpoints |
|---|---|
| Auth | `POST /auth/register`, `/auth/login`, `/auth/logout`, `/auth/mfa/verify`, `/auth/mfa/setup`, `/auth/password/forgot`, `/auth/password/reset`, `/auth/verify-email`, `GET /auth/github/start`, `/auth/github/callback`, `GET /me` |
| Orgs | `GET/POST /orgs`, `GET/PATCH /orgs/{org}`, `GET/POST/DELETE /orgs/{org}/members`, `POST /orgs/{org}/invites` |
| Tokens | `GET/POST/DELETE /me/tokens` |
| Projects | `GET/POST /orgs/{org}/projects`, `GET/PATCH/DELETE /projects/{id}`, `GET/POST /projects/{id}/targets` |
| Domains | `POST /orgs/{org}/domains`, `POST /domains/{id}/verify` |
| Scans | `POST /projects/{id}/scans`, `GET /scans/{id}`, `GET /scans/{id}/events` (SSE), `GET /scans/{id}/sbom` |
| Import | `POST /projects/{id}/imports` (multipart: sarif / cyclonedx / trivy / gitleaks / zap) |
| Findings | `GET /projects/{id}/findings`, `GET /orgs/{org}/findings` (filters), `GET/PATCH /findings/{id}`, `POST /findings/bulk`, `GET/POST /findings/{id}/comments`, `POST /findings/{id}/github-issue` |
| AI | `POST /findings/{id}/ai/explain`, `/ai/fix`, `/ai/triage` · `GET/PUT /orgs/{org}/ai-provider` |
| Policy | `GET/POST/DELETE /projects/{id}/ignore-rules`, `GET/PUT /orgs/{org}/sla-policy` |
| Reports | `GET /projects/{id}/export?format=csv|json|sarif|vex`, `GET /orgs/{org}/dashboard` |
| Admin | `GET /orgs/{org}/audit-log`, `GET /admin/health` (scan queue, feed freshness, engine versions) |
| Account | `GET /me/export`, `DELETE /me` |
| Webhooks in | `POST /webhooks/github` (HMAC-verified) |

**CLI contract (`jvt`):**
```
jvt scan [PATH] --project ID [--types sca,secret,sast,iac] [--upload] [--fail-on p0,p1,secret]
jvt import FILE --project ID --format sarif|cyclonedx|trivy|gitleaks|zap
jvt policy check --project ID --fail-on p1
```
Auth via `JVT_TOKEN` and `JVT_URL` env vars. Exit codes: 0 pass, 1 policy failed, 2 error.
`jvt scan` runs the same engines locally through the published `ghcr.io/<owner>/jenavulntrac-scanner` image
(pinned digest), so CI results match server results.

## 9. Frontend

- **Stack:** React 19, Vite, TypeScript strict, Tailwind, shadcn/ui (Radix), TanStack Router + Query,
  `motion` for transitions (respects `prefers-reduced-motion`), Recharts for the dashboard.
- **Pages:** Sign in / up / 2FA · Org dashboard · Projects list · Project (findings table, SBOM, scans, settings) ·
  Finding drawer (details, evidence, history, AI panel, actions) · Scan live view · Imports · Settings (members,
  tokens, AI provider, SLA, notifications, domains) · Audit log · Legal pages · Public demo entry.
- **Findings table:** server-side filters, keyboard shortcuts (j/k move, c confirm, f false positive, a accept),
  bulk select, saved filters in the URL.
- **Visual direction:** a calm, dense "terminal-meets-ledger" look. Dark-first neutral surfaces, one accent
  color, priority colors only where they carry meaning (P0–P4 chips), monospace for paths/versions, no
  decorative gradients. Final palette and type pairing come from the ui-ux-pro-max search at M0. Check at 375 px
  and 1280 px.
- **Security:** no tokens in localStorage (HttpOnly session cookie). All finding content rendered as text. Code
  snippets through a highlighter that escapes HTML. No `dangerouslySetInnerHTML`. AI output rendered as
  sanitized Markdown (no raw HTML, links `rel="noopener noreferrer nofollow"`).

## 10. Security architecture

### 10.1 Authentication and sessions
- Passwords: argon2id (`argon2-cffi`, memory 64 MB, t=3). Min length 12, checked against the HIBP k-anonymity range
  API (optional, on by default on demo).
- GitHub OAuth via Authlib with `state` + PKCE. Accounts link by verified email only.
- TOTP (pyotp, RFC 6238, ±1 step) with 10 hashed recovery codes. Required for instance admins.
- Sessions: server-side, 256-bit random id, cookie `__Host-jvt_session` (`Secure; HttpOnly; SameSite=Lax;
  Path=/`). Rotated on login and privilege change. Idle 7 days, absolute 30 days.
- CSRF: double-submit token header `X-CSRF-Token` on all state-changing cookie-authenticated requests.
- API tokens: `jvt_<8-char prefix>_<32-byte secret>`, stored as SHA-256, scoped (`scan:write`, `findings:read`,
  ...), expiring (max 1 year), last-used tracked. Tokens bypass CSRF (no cookies).
- Login throttling: per-account and per-IP exponential backoff. Generic error messages.

### 10.2 Authorization and tenant isolation
- Every router dependency resolves `(user, org, role)` once. Handlers use a scoped repository that **always**
  adds `org_id = :org` to queries. Raw session access outside repositories is blocked by a lint rule.
- Role matrix lives in one table in `core/authz.py`. Viewer = read, Member = triage + scan, Admin = settings +
  members, Owner = delete org + billing-free ownership transfer.
- Object ids in URLs are UUIDv7 but never trusted: each lookup checks `org_id`.
- **Tests:** a parametrized test hits every endpoint as a user from org B against org A objects and expects 404.
  CI fails if a new route is missing from the test list.

### 10.3 SSRF and egress control (DAST, repo URLs, webhooks)
- Resolve the hostname, reject if **any** A/AAAA record is private, loopback, link-local, CGNAT, multicast,
  `0.0.0.0/8`, the Docker networks, or a metadata address (169.254.169.254, fd00:ec2::254). Then connect to that
  resolved IP (pinning) so DNS rebinding can't swap it.
- Redirects are re-checked hop by hop (max 5).
- ZAP sits on its own Docker network with no route to `db`/`api`. Host firewall (nftables `DOCKER-USER`
  chain) drops its egress to RFC1918 and metadata ranges as a second layer.
- DAST only for `domain_verifications.verified_at` within the last 30 days. Re-checked before each scan.
- Outgoing webhooks use the same guard.

### 10.4 Secrets at rest
- App secrets come from environment variables only (`.env` on the host, mode 600, never committed).
  `.env.example` lists names only.
- Field encryption for third-party secrets (AI keys, webhook URLs, TOTP secrets): `cryptography` Fernet with
  `JVT_ENCRYPTION_KEYS` (comma-separated, first one encrypts, all decrypt, so keys can rotate).
- Leaked secrets found in scans: only `secret[:4]…` + SHA-256 stored. Never logged.
- Logs: a structlog processor scrubs tokens, `Authorization` headers, cookies and anything matching our token
  format.

### 10.5 Worker hardening
```yaml
worker:
  user: "10001:10001"
  read_only: true
  tmpfs: ["/work:size=1g,mode=1700", "/tmp:size=256m"]
  cap_drop: [ALL]
  security_opt: ["no-new-privileges:true"]
  pids_limit: 512
  mem_limit: 1536m
  # no docker.sock, no host mounts besides the trivy-db cache volume
```
- Per-scan workdir under `/work/<scan_id>`, `rm -rf` in a `finally` block and at worker start.
- Engines get a minimal env (`PATH`, `HOME`, engine-specific flags). No DB credentials in their env.
- Hard wall-clock timeout per engine and per scan (demo: 10 min).

### 10.6 HTTP hardening
- Headers: strict CSP (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';
  img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'`), HSTS (preload-ready), `X-Content-Type-Options`,
  `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` minimal.
- CORS: same origin only. The CLI uses tokens, not CORS.
- Rate limits at the proxy (per IP) and in the API (per user/token, DB-backed sliding window for scan creation).
- Uploads: size caps (SARIF 50 MB, zip 200 MB), content sniffing, parsed with `defusedxml` for any XML.
- Dependencies: `pip-audit` / `npm audit` in CI. JenaVulnTrac scans its own repo on every PR (dogfooding).

### 10.7 AI safety (FR-60 – FR-65)
- Provider interface: `explain(finding) / fix(finding) / triage(finding) -> structured JSON` (Pydantic-validated).
  Anthropic: Messages API with a JSON-schema tool. Default model `claude-sonnet-5-5`, `claude-haiku-5-5` for
  triage hints. Ollama: `/api/chat` with `format` schema.
- Repo content is **untrusted input** (prompt injection is expected). It's wrapped in clearly delimited data
  blocks. The system prompt tells the model to treat it as data. Output is schema-validated. AI output can't change
  state: no tools that write, and triage hints need a human click.
- Never sent: secret values (secret findings get explain-only on rule metadata), env files, files over the
  snippet cap. Only the finding, ≤ 40 lines of surrounding code and package metadata.
- Responses cached per `(finding fingerprint, prompt version, model)` in `findings.ai_summary`.
- Per-org daily AI call cap (configurable). Calls logged (no content) in the audit log.

### 10.8 Threat model (STRIDE summary; full version in `docs/THREAT_MODEL.md` at M6)

| Threat | Example | Control |
|---|---|---|
| Spoofing | Stolen session / token | HttpOnly `__Host-` cookie, TOTP, token scopes + expiry, session revoke |
| Tampering | Malicious repo exploits a parser | No code execution, hardened worker, defusedxml, size limits, fuzz tests on importers |
| Repudiation | "I didn't accept that risk" | Append-only audit log, `finding_events` with actor + reason |
| Information disclosure | Cross-tenant read, leaked secrets in DB | Scoped repositories + isolation tests, secret redaction, field encryption |
| Denial of service | Zip bomb, huge repo, scan flood | Caps, tmpfs limits, quotas, timeouts, queue concurrency |
| Elevation of privilege | Member edits roles, SSRF to metadata | Central role matrix + tests, SSRF guard + egress firewall |
| Supply chain | Compromised scanner release | Digest/SHA pinning, checksum verification, manual review of Renovate PRs, signed releases |

## 11. Deployment

### 11.1 Hosted demo (Server 1, `46.224.182.143`)
- DNS: `A vulntrac.jenatechs.us → 46.224.182.143`.
- Path: `/opt/jenavulntrac` with `docker compose --profile dast up -d`. Ports bound to `127.0.0.1` only. The
  server's existing reverse proxy terminates TLS and forwards to them. **To check at M6:** which proxy Server 1
  runs (nginx or Caddy) and how much free RAM it has next to Jenaclaw and n8n.
- Budget on Server 1: ~2.5 GB peak with `dast` (api 384 MB, worker 1.5 GB at peak, db 512 MB, ZAP 1 GB only while
  a DAST scan runs). If memory is tight, ZAP is started on demand by the worker through a small sidecar, or left off.
- Backups: nightly `pg_dump` (compressed, 14 days) to the existing backup location. Restore tested at M6.
- jenatechs.us: add a "VulnTrac" menu link (06_WEBSITES/jenatechs-website) pointing to the subdomain.
- Email: Resend from `info@jenatechs.us` (verification, reset, alerts only. No marketing emails in v1).

### 11.2 Self-hosting
```bash
git clone https://github.com/<owner>/jenavulntrac && cd jenavulntrac/deploy
cp .env.example .env    # set JVT_DOMAIN, JVT_SECRET_KEY, JVT_ENCRYPTION_KEYS, DB password
docker compose up -d    # add --profile dast for ZAP
docker compose exec api jvt-admin create-admin you@example.com
```
Bundled Caddy gets TLS automatically. Minimum host: 2 vCPU, 4 GB RAM, 20 GB disk.

### 11.3 CI/CD (GitHub Actions, every `uses:` pinned to a commit SHA)
- `ci.yml` on PR: ruff + mypy (strict) + pytest (Postgres service), web lint + typecheck + vitest + build,
  Playwright smoke against compose, `jvt scan .` on our own repo with `--fail-on p0,p1,secret`.
- `release.yml` on tag `v*`: build multi-arch images, push to GHCR, **cosign keyless sign**, attach CycloneDX
  SBOM and SLSA provenance, publish CLI to PyPI via trusted publishing.
- Renovate for dependency updates. Grouped weekly. Scanner engine bumps need manual review of upstream release
  notes.
- Branches: `main` protected, `feature/*`, `fix/*`. Commits `[type](scope): message`. Tags `v1.x.x`.

## 12. Testing strategy

| Layer | Tooling | What |
|---|---|---|
| Unit | pytest | Every parser against real fixtures. Fingerprints stable under line shifts. Priority table (one test per row). Ignore-rule matching. Redaction. |
| Integration | pytest + Postgres | Job queue claim/retry, full scan of `examples/vulnerable-app` with real engines (marked `slow`) |
| Security | pytest | Tenant isolation over all routes, authz matrix, CSRF, SSRF guard (private IPs, rebinding, redirects), zip-slip/zip-bomb, token scopes |
| Fuzz | Hypothesis | SARIF/CycloneDX importers never crash or hang on malformed input |
| Frontend | Vitest + Testing Library | Findings table filters, triage dialogs |
| E2E | Playwright | Sign up → 2FA → create project → scan → triage → export. Demo org read-only. Checked at 375 px and 1280 px. |
| Accuracy | Script | Noise-reduction metric and finding counts on 3 reference repos, tracked per release |

## 13. Configuration (env vars)

| Variable | Purpose |
|---|---|
| `JVT_DOMAIN` | Public hostname |
| `JVT_SECRET_KEY` | Session/CSRF signing |
| `JVT_ENCRYPTION_KEYS` | Fernet keys for field encryption (rotation list) |
| `DATABASE_URL` | Postgres DSN |
| `GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET` | GitHub login |
| `GITHUB_APP_ID` / `GITHUB_APP_PRIVATE_KEY` / `GITHUB_WEBHOOK_SECRET` | Private repos, PR checks |
| `RESEND_API_KEY` or `SMTP_URL`, `MAIL_FROM` | Email |
| `WORKER_CONCURRENCY`, `MAX_REPO_MB`, `SCAN_TIMEOUT_S` | Worker limits |
| `DEMO_MODE` | Turns on demo limits, host allowlist, demo org |
| `ZAP_API_URL`, `ZAP_API_KEY` | DAST add-on |

All are added to `deploy/.env.example`, and the hosted ones to `C:\JenaTechs\MASTER.md` at deploy time.

## 14. Pre-launch checklist (M6)

- [ ] `pytest`, web build, Playwright and the self-scan all pass in CI
- [ ] Tenant-isolation test covers every route
- [ ] SSRF tests pass. DAST refuses an unverified domain and a domain resolving to 10.0.0.1.
- [ ] Scanned code never executes (review engine flags. No package-manager calls.)
- [ ] All images/binaries/Actions pinned by digest/SHA. Release signed. SBOM attached.
- [ ] Legal pages live, footer links, sign-up consent line, essential cookies only
- [ ] Data export + account delete work
- [ ] Backups run, restore tested
- [ ] Demo org seeded. Demo limits on. Rate limits verified.
- [ ] Contrast 4.5:1, keyboard navigation, 44 px touch targets, no horizontal scroll at 375 px, reduced motion
- [ ] README, self-host guide, CLI/API docs, THREAT_MODEL.md, SECURITY.md (with a disclosure address) published
- [ ] DEPLOY_PROTOCOL.md followed. RESUME.md updated. Tag `v1.0.0`.

## 15. Architecture decision records (short form)

| ADR | Decision | Rejected alternatives |
|---|---|---|
| 001 | FastAPI + SQLAlchemy async | Django (heavier, DefectDojo already occupies that design), Go (smaller contributor pool) |
| 002 | Postgres as queue (`SKIP LOCKED` + `LISTEN/NOTIFY`) | Redis + Celery/RQ (extra service, more RAM) |
| 003 | Subprocess engines inside a hardened worker | Docker-in-Docker / docker.sock per scan (root-equivalent access to the host) |
| 004 | Fingerprint = issue identity, location stored separately | Hash including line numbers (duplicates on every edit) |
| 005 | Opengrep + opengrep-rules (LGPL-2.1 + Commons Clause, see rules/LICENSES.md) + own rules | Semgrep registry rules (license forbids service use) |
| 006 | Server-side sessions in Postgres | JWT in localStorage (XSS-exposed, hard to revoke) |
| 007 | SSE for scan progress | WebSockets (more proxy config, not needed for one-way updates) |
| 008 | BYOK AI, structured output only, no write tools | Hosted key on demo (cost), agentic auto-fix (risk) |

## 16. As built (v1.0, 2026-11-30)

What changed from this design while building, and why.

| Area | Design said | Built | Why |
|---|---|---|---|
| Database access | SQLAlchemy async | SQLAlchemy 2 sync + psycopg 3; FastAPI runs sync handlers in its thread pool | Less code, same throughput at this scale |
| Scan progress | Server-sent events | Polling every 2–3 s while a scan runs | No proxy configuration, one-way updates only |
| Rule license | LGPL-2.1 | The opengrep-rules LICENSE is LGPL-2.1 **plus the Commons Clause** | Found when reading the actual file; documented in `rules/LICENSES.md`, build arg `BUNDLE_COMMUNITY_RULES=false` removes them |
| SAST dedup | Fingerprint by rule id | Fingerprint by primary CWE + file + code line; other rules recorded in `evidence.also_matched` | Up to five rules flagged the same SQL injection line |
| Low/info severity | Table only | Low severity capped at P3 and info at P4 unless in KEV | Stops "missing header"-type findings becoming P1 |
| Web container | Caddy on 80/443 as root | Caddy as uid 10001 on 8080/8443; host maps 80/443 | Our own IaC scan (DS-0002) flagged root |
| Worker `/tmp` | noexec tmpfs | `exec` allowed on `/tmp` | The Opengrep binary unpacks and runs a helper there |
| Trivy temp files | tmpfs | `TMPDIR` on the Trivy cache volume | The vulnerability DB (~1 GB unpacked) didn't fit in tmpfs |
| AI | `claude-sonnet-5-5` default | `claude-opus-5-5` default, Sonnet/Haiku selectable; structured JSON output via `output_config.format`; server-side refusal fallback | Current API guidance; forced tool choice is rejected by current models |
| Demo AI | Pre-generated | `seed_ai.json` notes for six demo findings, labeled "Pre-generated for the demo" | No live key on the public demo |
| Pagination | Cursor | Offset + limit (max 500) | Simpler; result sets are small per project |

Measured on the bundled sample app: 253 raw engine results → 130 findings (49% fewer). On
`snyk-labs/nodejs-goof`: 573 raw → 257 findings → 114 upgrade groups (80% noise removed), 566 SBOM components,
about 60 s end to end, most of it Opengrep loading ~800 rules.
