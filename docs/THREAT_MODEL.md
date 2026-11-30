# Threat model

JenaVulnTrac accepts untrusted code, URLs and files from the internet, runs security tools on them, and stores
sensitive results. This document lists what can go wrong and what stops it, using STRIDE per trust boundary.

## Assets

1. Findings and code snippets. They describe how to attack a customer's software.
2. Credentials found by the secret scanner.
3. User accounts, sessions, API tokens, AI provider keys and webhook URLs.
4. The scanner host itself, which may run other services.

## Trust boundaries

| # | Boundary | Untrusted input |
|---|---|---|
| B1 | Browser / CLI → API | every request |
| B2 | API → worker (through the job table) | repo URLs, uploads, image references, website URLs |
| B3 | Worker → scanned code | file contents, git metadata, symlinks, archive entries |
| B4 | Worker → internet | git hosts, registries, websites, vulnerability feeds |
| B5 | API → AI provider | finding text, which may carry prompt injection from the scanned repo |

## Threats and controls

| STRIDE | Threat | Control | Where |
|---|---|---|---|
| S | Stolen session cookie | `__Host-` cookie, HttpOnly, Secure, SameSite=Lax; server-side sessions that can be revoked; new session on login; idle and absolute expiry | `api/auth.py`, `deps.py` |
| S | Password guessing | Argon2id, 12+ characters, per-IP and per-email rate limits, the same error for unknown emails, TOTP 2FA with hashed recovery codes | `security.py`, `api/auth.py` |
| S | Leaked API token | Stored as SHA-256 only, expiry of at most 1 year, read/write scopes, bound to one organization, can't manage the account | `security.py`, `deps.py` |
| S | Login or OAuth CSRF | `state` + PKCE for GitHub; CSRF header required on every cookie-authenticated write | `api/auth.py`, `deps.py` |
| T | Malicious repo attacks the host | Code is never executed (no installs, no builds); git hooks disabled, only https allowed, no submodules, no LFS, no symlinks; non-root read-only worker with `cap_drop: ALL`, `no-new-privileges`, pid and memory limits; no Docker socket | `source.py`, `deploy/docker-compose.yml` |
| T | Zip slip or zip bomb | Paths checked against the extraction root, symlinks skipped, file-count and streamed-size limits | `source.py`, `tests/test_units.py` |
| T | Malformed scanner output or import | Pydantic models, parser tests on real fixtures, imports capped at 50 MB, nothing executed | `scanners/`, `tests/test_parsers.py` |
| T | Compromised scanner release (as happened to Trivy in March 2026) | Binaries pinned by version and SHA-256, images by digest, GitHub Actions by commit SHA, npm packages installed only if at least two weeks old | `backend/Dockerfile`, `.github/workflows/` |
| R | "I never accepted that risk" | Append-only audit log with actor and IP; finding history with a required reason for every state change | `models.AuditLog`, `FindingEvent` |
| I | Cross-tenant data access | Every object route goes through `load()`/`authorize()`; non-members get 404; a test calls every route as another organization and fails CI when a new route isn't listed | `deps.py`, `tests/test_isolation.py` |
| I | Stored secrets | Only a SHA-256 hash and the first 4 characters are kept; the raw Gitleaks report is deleted at once; snippets are redacted; secret values are never sent to AI | `scanners/engines.py`, `ai.py` |
| I | SSRF via repo URL, webhook, website or Ollama URL | The hostname must resolve only to public IPs (blocks RFC 1918, loopback, link-local, CGNAT and cloud metadata); no credentials in URLs; webhooks don't follow redirects; optional host allowlist; DNS TXT proof of ownership for website scans | `netguard.py`, `tests/test_units.py` |
| I | XSS through finding content | React escapes text; reference links limited to http(s); strict CSP (`script-src 'self'`, no inline script, self-hosted fonts) | `web/`, `web/Caddyfile` |
| I | Spreadsheet formula injection in exports | Cells starting with `=`, `+`, `-` or `@` get a leading `'` | `api/findings.py`, `tests/test_findings.py` |
| I | Third-party key exposure | AI keys, webhook URLs and TOTP secrets encrypted with rotating Fernet keys and never returned by the API | `security.py` |
| D | Resource exhaustion | Per-user scan rate limits, daily organization quotas, one concurrent scan per organization on public instances, clone and upload size limits, per-engine timeouts, tmpfs size limits | `api/projects.py`, `config.py` |
| E | Member makes themselves admin | One role table; only owners change owner roles; the last owner can't be removed; the demo organization is read-only for everyone except instance admins | `api/orgs.py`, `deps.py` |
| E | Prompt injection through scanned code | Repo content sent as delimited data with an instruction to treat it as data; output constrained to a JSON schema; the AI has no tools and can't change anything | `ai.py` |

## Known gaps, accepted for v1

- The rate limiter lives in each API process. Put limits at the reverse proxy if you run several API nodes.
- ZAP resolves DNS itself, so DNS rebinding between our check and ZAP's request is possible. Mitigation: a host
  firewall rule on the `zapnet` Docker network (see SELF_HOSTING.md).
- The worker's `/tmp` allows exec, because the Opengrep binary unpacks a helper there.
- No reachability analysis yet: a vulnerable dependency is reported even if the vulnerable function is never called.
