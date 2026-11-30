# JenaVulnTrac: where things stand

Last updated: 2026-11-30

## State

- **v1.0.0 released.** Code public at https://github.com/abeiy2099-design/jenavulntrac (CI green: lint, 152 tests including a
  real end-to-end scan, self-scan). Tag `v1.0.0` triggers the signed GHCR release (`release.yml`).
- **Server 1:** running in `/opt/jenavulntrac` (compose project `jenavulntrac`, web on 127.0.0.1:3200, nginx site
  `jenavulntrac`). Demo org seeded with real scans + pre-written AI notes. Admin login in `/root/jenavulntrac-admin.txt`.
- **Waiting on:** DNS A record `vulntrac` → `46.224.182.143` at IONOS. Then `certbot --nginx -d vulntrac.jenatechs.us --redirect`.
- **Website link:** branch `feature/vulntrac-nav-link` in `abeiy2099-design/jenatechai` adds "VulnTrac" to the jenatechs.us
  menu. Merge it after HTTPS works (merging deploys the site).

## Not done yet / ideas

- Email sending: no `RESEND_API_KEY` in the server `.env`, so verification/reset emails are only logged.
- GitHub login: needs an OAuth app (callback `https://vulntrac.jenatechs.us/api/v1/auth/github/callback`).
- ZAP website scanning is built but not enabled on Server 1 (RAM). Enable with `--profile dast` if memory allows.
- Lawyer review of the legal pages is pending (same as the JENA master set).
- Roadmap: private repos via GitHub App, PR comments, Jira/Linear, reachability analysis.

## Run locally

```bash
cd deploy && cp .env.example .env   # fill secrets
docker compose up -d --build        # http://localhost:8080
```
