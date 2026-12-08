# JenaVulnTrac: where things stand

Last updated: 2026-12-08

## State

- **v1.0.0 released.** Code public at https://github.com/abeiy2099-design/jenavulntrac (CI green: lint, 152 tests including a
  real end-to-end scan, self-scan). Tag `v1.0.0` triggers the signed GHCR release (`release.yml`).
- **Server 1:** running in `/opt/jenavulntrac` (compose project `jenavulntrac`, web on 127.0.0.1:3200, nginx site
  `jenavulntrac`). Demo org seeded with real scans + pre-written AI notes. Admin login in `/root/jenavulntrac-admin.txt`.
- **Live:** https://vulntrac.jenatechs.us (Let's Encrypt, auto-renew). DNS A record at IONOS. jenatechs.us menu has a
  "VulnTrac" link and `jenatechs.us/vulntrac` redirects here (jenatechai main a2d5dc5, deployed by Vercel).
- Production smoke test passed 2026-11-30: HTTPS sign-up with `__Host-` cookie, real repo scan (573 -> 257 findings),
  SSRF guard (422 on 169.254.169.254), account deletion.

- 2026-12-01: in-app "How to use" guide (/app/guide) + dashboard steps/tip, zip hint, scan next-steps (84cd97b).
  Server 1 now runs JVT_TAG=1.0.1 (web image rebuilt; app:1.0.1 is a re-tag of 1.0.0). Rollback: JVT_TAG=1.0.0 in deploy/.env.
- 2026-12-08: website scanning (ZAP, passive) ON in production. Server 1 runs JVT_TAG=1.0.2 with `--profile dast`
  (always use `docker compose --profile dast up -d` there, or ZAP stops). ZAP bridge is `jvt-zap`; systemd unit
  `jvt-zap-firewall` (deploy/zap-firewall.sh) drops its traffic to private/Tailscale/metadata ranges and the host.
  ZAP uses ~400 MB. Turn off: blank ZAP_API_URL/ZAP_API_KEY in deploy/.env, `docker compose stop zap`, `up -d`.
  Rollback app: JVT_TAG=1.0.1.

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
