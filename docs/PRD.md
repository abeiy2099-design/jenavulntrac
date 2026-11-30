# JenaVulnTrac — Product Requirements Document

**Tagline:** Developer-friendly vulnerability management and application security.
**Owner:** JENA Tech and Sport Consulting LLC (open source, Apache-2.0)
**Status:** Draft v1.0 · 2026-11-29
**Hosted demo:** `https://vulntrac.jenatechs.us` (linked from the jenatechs.us menu)
**Companion doc:** [TECHNICAL_DESIGN.md](./TECHNICAL_DESIGN.md)

---

## 1. Summary

Small teams run three or four free scanners, get a few hundred findings in four different formats, and stop
reading them. The commercial tools that fix this (Snyk, Aikido, GitHub Advanced Security) cost per developer
and send your code to someone else's cloud.

JenaVulnTrac runs the best open-source scanners for you, merges their output into one list, removes
duplicates, and ranks what's left by whether it's actually being exploited. You can self-host it with one
`docker compose up` on a small VPS, or try it on the hosted demo.

It does four things:

1. **Scan.** Dependencies, secrets, source code, containers, infrastructure-as-code and live websites.
2. **Merge.** One normalized finding format, with duplicates removed across scanners and across scans.
3. **Prioritize.** CISA KEV, FIRST EPSS and CVSS, plus whether the app is internet-facing, become one
   priority (P0–P4) and a fix-by date.
4. **Track.** Triage states, owners, comments, risk acceptance with expiry, SLA tracking, CI gates and reports.

## 2. Why now (research notes)

| Finding | Source | What it means for us |
|---|---|---|
| Aikido's pitch is "no noise": it wraps open-source scanners, removes duplicates and auto-triages | aikido.dev | The aggregator model works commercially. We build the open, self-hostable version. |
| DefectDojo supports 200+ scanner formats and removes duplicates with a per-tool hash of chosen fields | docs.defectdojo.com | Proven way to remove duplicates. We copy the idea but keep the tool small. DefectDojo is heavy (Django, Celery, Redis, many services). |
| Since Dec 2024, Semgrep's rule library can't be redistributed or offered as a service. The engine stays LGPL-2.1. | semgrep.dev/legal/rules-license, InfoQ Feb 2025 | We use **Opengrep** (LGPL fork) with rules we can legally ship. We never bundle Semgrep registry rules. |
| Trivy's GitHub Actions and the v0.69.4 binary were compromised on 2026-03-19/20 (CVE-2026-33634) | GHSA-69fq-xp46-6x23, CrowdStrike | Pin every scanner, image and Action by SHA or digest and verify checksums. A security tool has to model this itself. |
| CISA BOD 26-04 (June 2026) replaced BOD 22-01. Fix deadlines now depend on exposure, KEV status, whether exploitation can be automated, and technical impact. | cyberquell.com, safeguard.sh summaries of BOD 26-04 | We build that decision table in as the default SLA policy. No open-source tool we found does this yet. |
| EPSS API (`api.first.org/data/v1/epss`), CISA KEV JSON feed and OSV.dev API are free and keyless | first.org, cisa.gov, osv.dev | Enrichment costs nothing. No paid feeds needed. |

### Competitor map

| Product | Model | Strength we borrow | Gap we fill |
|---|---|---|---|
| Snyk | SaaS, per dev | Fix PRs, dev-first UX | Price, code leaves your network |
| GitHub Advanced Security | Per committer | SARIF, PR annotations | GitHub-only, expensive for small teams |
| Aikido | SaaS, freemium | Scanner aggregation, noise reduction | Closed source, can't self-host |
| Semgrep AppSec Platform | SaaS + LGPL engine | Rule syntax, taint analysis | Best features are paid |
| SonarQube Community | Self-host | Code quality + SAST | Weak on SCA, secrets, DAST |
| DefectDojo | Self-host OSS | Imports everything, dedup | Heavy to run, dated UX, runs no scanners itself |
| OWASP Dependency-Track | Self-host OSS | SBOM-first portfolio risk | SCA only |
| Trivy / Gitleaks / ZAP alone | CLI | Excellent engines | No history, triage or prioritization |

**Positioning:** Aikido-style "it scans for you and hides the noise", DefectDojo-style imports and
self-hosting, small enough for a 2 vCPU / 4 GB VPS.

## 3. Goals and non-goals

### Goals (v1)
- G1. First scan result within **3 minutes** of signing up (public repo URL → findings).
- G2. Show **at least 60% fewer items** than the raw scanner output on the reference test repos, by removing
  duplicates and grouping. Measured, not claimed.
- G3. Every finding gets a priority and a fix-by date with a readable reason
  ("In CISA KEV, internet-facing → 3 days").
- G4. Self-host with one command. Runs in **≤ 2 GB RAM** idle and **≤ 4 GB** while scanning (ZAP add-on excluded).
- G5. Usable as a CI gate: a single CLI/GitHub Action fails a build on a policy you set.
- G6. A portfolio-grade codebase: tested, documented, scans itself in CI, signed releases.

### Non-goals (v1)
- Runtime protection, cloud posture (CSPM) or endpoint agents.
- Auto-generated fix pull requests (AI suggests the fix, a human applies it). Roadmap.
- Billing. The hosted demo is free. No Stripe in v1.
- Authenticated DAST (logged-in crawling) and active attack scans. v1 runs ZAP's **passive baseline** only.
- Our own vulnerability database. We use OSV, NVD data via scanners, EPSS and KEV.

## 4. Users

| Persona | Need | What wins them |
|---|---|---|
| **Solo developer / freelancer** | "Is my side project or client site safe?" | Paste a repo URL, get a short ranked list, copy the fix |
| **Small-team tech lead** (5–50 devs) | One place for all findings, a CI gate, SLA reports for clients or auditors | Self-host, PR checks, CSV/PDF report, no per-seat price |
| **AppSec engineer** | Import other tools, triage fast, suppress noise properly | SARIF/CycloneDX import, bulk triage, expiring risk acceptance, audit log |
| **Hiring manager / recruiter** (demo visitor) | "What did this person build?" | Read-only demo org with real data, clean UI, architecture docs, signed releases |

## 5. Functional requirements

Priority: **M** = must for v1, **S** = should for v1, **C** = could / roadmap.

### 5.1 Accounts and organizations
| ID | Requirement | Pri |
|---|---|---|
| FR-01 | Sign up / sign in with email + password, or with GitHub OAuth | M |
| FR-02 | Email verification and password reset | M |
| FR-03 | TOTP two-factor authentication (authenticator app) with recovery codes | M |
| FR-04 | Organizations with roles: Owner, Admin, Member, Viewer | M |
| FR-05 | Invite members by email | S |
| FR-06 | Personal API tokens (scoped, expiring, shown once) for CLI and CI | M |
| FR-07 | A read-only **demo org** with seeded results that anyone can open without signing up | M |
| FR-08 | Export all my data (JSON) and delete my account | M |
| FR-09 | SSO (OIDC/SAML) | C |

### 5.2 Projects and targets
| ID | Requirement | Pri |
|---|---|---|
| FR-10 | Create a project. Flag it **internet-facing** yes/no (used for priority) and set a business criticality (low/med/high) | M |
| FR-11 | Target types: public Git repo (HTTPS URL), zip upload, container image reference, website URL | M |
| FR-12 | Private GitHub repos via a GitHub App installation (read-only contents) | S |
| FR-13 | Website targets require **domain ownership verification** (DNS TXT record) before any DAST scan | M |
| FR-14 | Tag projects (team, environment) and filter by tag | S |

### 5.3 Scanning
| ID | Requirement | Pri |
|---|---|---|
| FR-20 | **SCA**: find vulnerable dependencies from lockfiles and manifests (OSV-Scanner + Trivy) | M |
| FR-21 | **SBOM**: generate a CycloneDX 1.6 SBOM per scan. Download it, or import one | M |
| FR-22 | **Secrets**: Gitleaks over the working tree and, optionally, full git history. Store secret values **redacted** (first 4 chars + hash), never in full. | M |
| FR-23 | **SAST**: Opengrep with a bundled, license-clean ruleset. Users can add custom rules (YAML). | M |
| FR-24 | **IaC**: Trivy misconfiguration scan for Terraform, Kubernetes, Dockerfile, Helm, CloudFormation | M |
| FR-25 | **Container image**: Trivy image scan by reference (public registries in v1) | M |
| FR-26 | **DAST**: OWASP ZAP passive baseline against a verified domain. Optional compose profile. | M |
| FR-27 | **Import** results from any tool that emits SARIF 2.1.0, CycloneDX (with VEX), or Trivy/Gitleaks/ZAP JSON | M |
| FR-28 | Run scans on demand, on a schedule (daily/weekly), and from CI via CLI/API | M |
| FR-29 | Scan progress shown live (queued → cloning → scanning → enriching → done), with per-scanner status and logs | M |
| FR-30 | A failed scanner doesn't fail the whole scan. Partial results are kept and the failure is shown. | M |
| FR-31 | Scheduled re-check of existing SBOMs against new advisories without re-cloning (new CVE → new finding) | S |

### 5.4 Findings, deduplication and prioritization
| ID | Requirement | Pri |
|---|---|---|
| FR-40 | All results normalized into one finding model (type, rule/vuln id, title, severity, location, evidence, fix, references, CWE, CVE) | M |
| FR-41 | **Deduplication across scans**: the same issue in the next scan updates "last seen". It does not create a new finding. Survives line-number shifts. | M |
| FR-42 | **Deduplication across scanners**: OSV-Scanner and Trivy reporting the same CVE in the same package become one finding with two sources | M |
| FR-43 | **Grouping**: many CVEs fixed by one upgrade (e.g. `lodash 4.17.15 → 4.17.21`) shown as one actionable item | M |
| FR-44 | **Enrichment**: CVSS (v3.1/v4), EPSS score + percentile, KEV status (+ ransomware flag), CWE name, fixed version | M |
| FR-45 | **Priority P0–P4 and fix-by date** from the BOD 26-04-style decision table (exposure, KEV, automatable, impact). The reason is shown in plain words. | M |
| FR-46 | Org admins can edit the SLA policy (days per priority) | S |
| FR-47 | Auto-close: a finding missing from a complete scan of the same target is marked **Fixed** (re-opens if it comes back) | M |
| FR-48 | Simple reachability hint for SCA: is the vulnerable package a direct dependency, and is it imported anywhere in source? (static grep, labelled "hint") | S |

### 5.5 Triage workflow
| ID | Requirement | Pri |
|---|---|---|
| FR-50 | States: Open → Confirmed / False positive / Accepted risk / Fixed. Every change needs a reason and is logged. | M |
| FR-51 | **Accepted risk** requires an expiry date (max 365 days). When it expires the finding re-opens and the owner is notified. | M |
| FR-52 | Assign an owner, comment, @mention | S |
| FR-53 | Ignore rules (by path glob, rule id, package, CVE) at project or org level, with a reason and optional expiry. Also read `.jvtignore` from the repo. | M |
| FR-54 | Bulk actions on a filtered list | M |
| FR-55 | Export VEX (CycloneDX) statements from triage decisions | S |
| FR-56 | Push a finding to a GitHub issue (one click) | S |
| FR-57 | Jira / Linear integration | C |

### 5.6 AI assistant (optional, bring your own key)
| ID | Requirement | Pri |
|---|---|---|
| FR-60 | Org admins can connect an AI provider: Anthropic Claude (own API key) or a local Ollama URL. With nothing connected, every other feature still works. | M |
| FR-61 | **Explain**: a plain-English explanation of a finding and its real-world impact | M |
| FR-62 | **Fix suggestion**: a proposed code or config change shown as a diff. Never applied automatically. | M |
| FR-63 | **Triage hint**: "likely false positive / likely real" with a confidence level and reasoning. It's a suggestion only. A human makes the state change. | S |
| FR-64 | Secrets and secret values are **never** sent to the AI. Snippets are trimmed to the minimum context. | M |
| FR-65 | Demo org shows pre-generated AI explanations (no live key on the public demo) | M |

### 5.7 Dashboards, reports and CI
| ID | Requirement | Pri |
|---|---|---|
| FR-70 | Org dashboard: open findings by priority, overdue vs SLA, mean time to fix, trend over 90 days, top risky projects | M |
| FR-71 | Project page: findings list with filters (type, priority, state, scanner, KEV, has fix), SBOM view | M |
| FR-72 | Reports: CSV, JSON, SARIF export. Printable HTML summary report (save as PDF from browser). | M |
| FR-73 | CLI `jvt`: run scans locally, or upload results, and exit non-zero on policy (e.g. any P0/P1, any verified secret) | M |
| FR-74 | GitHub Action (pinned by digest) wrapping the CLI. Posts a summary to the job. | M |
| FR-75 | PR comments / GitHub check runs with new findings only (diff vs base branch) | S |
| FR-76 | Notifications: email (new P0/P1, SLA breach, risk acceptance expiring) and Slack/Discord/generic webhook | S |
| FR-77 | Public, read-only status badge per project ("0 critical") | C |

### 5.8 Admin and audit
| ID | Requirement | Pri |
|---|---|---|
| FR-80 | Audit log of security-relevant actions (login, token create, role change, triage, settings), exportable | M |
| FR-81 | Instance admin page (self-host): users, scan queue, scanner versions, feed freshness (EPSS/KEV last sync) | S |
| FR-82 | Usage limits per org (configurable on self-host; fixed on the demo, see §7) | M |

## 6. Non-functional requirements

| ID | Area | Requirement |
|---|---|---|
| NFR-01 | Footprint | Core stack ≤ 2 GB RAM idle on a 2 vCPU host. Web UI bundle ≤ 300 KB gzipped initial load. |
| NFR-02 | Performance | Median scan of a 50k-LOC repo (SCA + secrets + SAST + IaC) ≤ 3 min. Findings list for 10k findings loads in ≤ 1 s (paginated). |
| NFR-03 | Platform security | Target OWASP ASVS 5.0 Level 2 for the app itself. Annual self-review checklist in repo. |
| NFR-04 | Untrusted code | Scanned repos are **never executed or built**. No `npm install`, no build scripts, no git hooks. |
| NFR-05 | Isolation | Strict org (tenant) isolation, enforced in the data layer and covered by automated tests |
| NFR-06 | Supply chain | All images, binaries and Actions pinned by digest/SHA. Checksums verified at build. Releases signed (cosign) with SBOM + SLSA provenance. |
| NFR-07 | Privacy | Collect only what features need. Cloned code deleted after each scan. Only findings and snippets (≤ 10 lines) are kept. |
| NFR-08 | Availability (demo) | Best effort. Daily Postgres backup. Not an SLA product. |
| NFR-09 | Accessibility | WCAG 2.2 AA: keyboard navigation, 4.5:1 contrast, visible focus, reduced motion respected |
| NFR-10 | Browsers | Last 2 versions of Chrome, Edge, Firefox, Safari. Usable at 375 px wide. |
| NFR-11 | Docs | README quick start, self-host guide, CLI reference, API reference (OpenAPI), architecture, threat model, CONTRIBUTING, SECURITY.md |
| NFR-12 | Quality | Backend test coverage ≥ 80% on parsing, dedup, scoring and authz. E2E smoke tests on the main flows. |
| NFR-13 | Observability | Structured JSON logs, `/healthz` and `/readyz`, scan duration and failure counts in the admin page |

## 7. Public demo safety rules

The hosted instance must not become a free attack tool or a free compute farm.

- Repos: public HTTPS Git URLs only (github.com, gitlab.com, bitbucket.org in v1). Max **200 MB** clone, shallow,
  no submodules, no LFS.
- Live website scans: only domains the user has **verified by DNS TXT**. Passive baseline only. Requests to
  private, loopback, link-local and cloud-metadata addresses are blocked, also after redirects and DNS changes.
- Limits per free account: 3 projects, 10 scans/day, 1 concurrent scan, scan timeout 10 min, data kept 30 days.
- Sign-up rate limits per IP. Turnstile/hCaptcha on sign-up if abuse appears (switch, off by default).
- Container images: public registries only, ≤ 2 GB compressed.
- A clear acceptable-use rule in the Terms: scan only what you own or are authorized to test.

## 8. Legal and privacy (JenaTechs section 10)

The hosted demo is customer-facing, so it ships:
- `/legal/privacy`, `/legal/terms`, `/legal/refunds`, `/legal/cookies`, built from `C:\JenaTechs\_shared\legal\`
  with facts true for this app. Refund page: "JenaVulnTrac is free; there is nothing to refund."
- Footer links to all four, plus "JENA Tech and Sport Consulting LLC · Katy, Texas".
- Consent line under sign-up: "By creating an account you agree to the Terms of Service and Privacy Policy."
- **No cookie banner**: only essential cookies (session, CSRF). No analytics trackers in v1. The cookie policy says so.
- Data export and account delete (FR-08). Requests answered within 45 days.
- Self-hosters are the data controller for their own instance. The README says this.

## 9. Success metrics (first 90 days after launch)

| Metric | Target |
|---|---|
| Time from sign-up to first result (median) | ≤ 3 min |
| Noise reduction vs raw scanner output on reference repos | ≥ 60% |
| Demo sign-ups | 100 |
| GitHub stars | 150 |
| Self-host installs (opt-in ping, off by default) or issues opened by outside users | 10 |
| Scan failure rate | < 5% |

## 10. Release plan

| Milestone | Content | Exit criteria |
|---|---|---|
| **M0 Foundations** (week 1) | Repo, CI, compose stack, auth, orgs, projects | Sign up, 2FA, create project. CI green and self-scanning. |
| **M1 Scan engine** (weeks 2–3) | Job queue, clone sandbox, SCA/SBOM, secrets, SAST, IaC, image scans, parsers, normalization | Scan the reference repos end to end |
| **M2 Risk brain** (week 4) | Dedup, grouping, EPSS/KEV sync, priority + SLA, auto-close | Noise reduction measured. Every finding has a reason. |
| **M3 Workflow** (week 5) | Triage states, ignore rules, risk acceptance, audit log, dashboard, exports | Full triage loop works |
| **M4 Dev integrations** (week 6) | CLI, GitHub Action, SARIF/CycloneDX import, webhooks, email | CI gate fails a PR on a planted secret |
| **M5 AI + DAST** (week 7) | AI provider (Claude/Ollama), explain/fix/triage hint. Domain verification + ZAP baseline. | Works with and without AI. DAST blocked on unverified domains. |
| **M6 Launch** (week 8) | Demo org seed, legal pages, docs, threat model, signed v1.0.0 release, deploy to `vulntrac.jenatechs.us`, jenatechs.us menu link | Pre-launch checklist in TECHNICAL_DESIGN §14 passes |

## 11. Risks

| Risk | Impact | Mitigation |
|---|---|---|
| Demo abused to scan third parties | Legal/abuse reports, IP blocked | Domain verification, SSRF guard, passive-only DAST, rate limits, AUP |
| Malicious repo attacks the scanner host | Server compromise | Never execute repo code. Hardened, non-root, read-only worker. Resource limits. No Docker socket. |
| A scanner dependency is compromised (as Trivy was in 2026) | Supply-chain breach | Digest pinning, checksum verification, Renovate PRs reviewed by hand, cosign |
| Rule licensing (Semgrep) | Takedown / legal | Only ship rules under compatible licenses. Record license per rule pack in `rules/LICENSES.md`. |
| Server 1 is shared with Jenaclaw and n8n | Memory pressure | Container memory limits, 1 concurrent scan on demo, ZAP as optional profile |
| Low adoption | Weak portfolio signal | Read-only demo, a 60-second demo video, a write-up on the Trivy-incident design choices |
| AI gives a wrong fix | Bad change merged | AI never auto-applies. Shown as a suggestion with "verify before applying". |

## 12. Decisions log

| # | Decision | Why |
|---|---|---|
| D1 | Python (FastAPI) + React/Vite + Postgres, Docker Compose | Common language in security, easy to self-host, scanners integrate as CLIs |
| D2 | Hosted at `vulntrac.jenatechs.us` on Server 1, menu link from jenatechs.us | Subdomain keeps cookies and websockets simple. Scanners can't run on Vercel. |
| D3 | All six scan types in v1. ZAP as an optional compose profile. | Full AppSec coverage for the portfolio while the core stays light |
| D4 | AI is optional, bring your own key (Claude or local Ollama). Demo uses pre-generated text. | No running cost, no lock-in, no AI dependency |
| D5 | Own auth (argon2id + GitHub OAuth + TOTP) instead of Supabase | Open-source users must self-host without a Supabase account. This product is outside the JenaTechs Supabase rule on purpose. |
| D6 | Opengrep, not Semgrep registry rules | Semgrep Rules License forbids offering the rules as a service |
| D7 | Postgres-backed job queue, no Redis/Celery | One less service. `SKIP LOCKED` handles our scale. |
| D8 | Apache-2.0 license | Businesses can adopt it without legal friction. Best for adoption and hiring signal. |
| D9 | BOD 26-04-style decision table as the default SLA | Current US federal practice, explainable, a clear selling point |

## 13. Open questions (for later, not blocking)

1. GitHub username/org for the repo: `github.com/<you>/jenavulntrac`?
2. Sender address for demo emails: `info@jenatechs.us` through Resend (existing account)?
3. Do you want a short demo video and LinkedIn post at launch (M6)?
