# Self-hosting JenaVulnTrac

## Requirements

- A Linux server with **2 vCPU, 4 GB RAM, 20 GB disk** (add 1 GB RAM for the website scanner).
- Docker Engine 24+ with the Compose plugin.
- Outbound HTTPS to your git host (cloning), `ghcr.io` (Trivy database), `api.osv.dev`, `api.first.org` and `www.cisa.gov`.

## Install

```bash
git clone https://github.com/abeiy2099-design/jenavulntrac && cd jenavulntrac/deploy
cp .env.example .env
```

Fill in `.env`:

| Variable | How to generate |
|---|---|
| `POSTGRES_PASSWORD`, `JVT_SECRET_KEY` | `python3 -c "import secrets;print(secrets.token_urlsafe(48))"` |
| `JVT_ENCRYPTION_KEYS` | `python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())"` |
| `JVT_PUBLIC_URL` | The URL people will use, e.g. `https://vulntrac.example.com` |

Then:

```bash
docker compose up -d --build
docker compose exec api jvt-admin create-admin you@example.com
```

## HTTPS

**Let Caddy handle it (simplest).** Point DNS at the server, then in `.env` set:

```
JVT_SITE_ADDRESS=vulntrac.example.com
JVT_HTTP_BIND=0.0.0.0:80
JVT_HTTPS_BIND=0.0.0.0:443
```

The web container runs unprivileged on 8080/8443; the host maps 80/443 to them.

**Behind an existing reverse proxy (nginx, Traefik).** Keep the defaults (`JVT_SITE_ADDRESS=:8080`,
`JVT_HTTP_BIND=127.0.0.1:8080`) and proxy your domain to `http://127.0.0.1:8080`, passing `X-Forwarded-For`
and `X-Forwarded-Proto`. Raise the request size limit to 210 MB for uploads (`client_max_body_size 210m;` in nginx).

## Optional features

- **Website scanning (OWASP ZAP):** set `ZAP_API_URL=http://zap:8090` and a random `ZAP_API_KEY`, then
  `docker compose --profile dast up -d`. Add a host firewall rule that drops traffic from the Docker `zapnet`
  network to private ranges and `169.254.169.254`, as a second layer behind the app's own checks.
- **GitHub login:** create an OAuth app with callback `<JVT_PUBLIC_URL>/api/v1/auth/github/callback` and set
  `GITHUB_OAUTH_CLIENT_ID` and `GITHUB_OAUTH_CLIENT_SECRET`.
- **Email** (verification, password reset, alerts): set `RESEND_API_KEY` and `MAIL_FROM`. Without it, emails are written to the API log.
- **Demo organization:** `docker compose exec api jvt-admin seed-demo`, wait for the two scans to finish, then
  `docker compose exec api jvt-admin seed-demo-ai`.

## Running a public instance

Turn on the abuse limits in `.env`: `DEMO_MODE=true`, `LIMIT_PROJECTS=3`, `LIMIT_SCANS_PER_DAY=10`,
`RETENTION_DAYS=30`, `REPO_HOST_ALLOWLIST=github.com,gitlab.com,bitbucket.org`, `ALLOW_PRIVATE_AI_URL=false`.
Publish your own Privacy, Terms and Cookie pages: you are the data controller for your instance.

## Backups

```bash
docker compose exec -T db pg_dump -U jvt -Fc jvt > jvt-backup.dump               # backup
docker compose exec -T db pg_restore -U jvt -d jvt --clean < jvt-backup.dump     # restore
```

Keep `.env` (especially `JVT_ENCRYPTION_KEYS`) safe with your backups. Encrypted fields can't be read without it.

## Upgrading

```bash
git pull && docker compose up -d --build   # database migrations run when the api starts
```

## Rotating the encryption key

Put a new key in front: `JVT_ENCRYPTION_KEYS=<new>,<old>`. New writes use the new key; old values still decrypt.
