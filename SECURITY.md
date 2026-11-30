# Security policy

## Reporting a vulnerability

Please report security problems in JenaVulnTrac privately, not in a public issue.

- Use GitHub's **Report a vulnerability** button (Security tab → Advisories), or
- email **info@jenatechs.com** with "Security" in the subject.

Include what you found, how to reproduce it, and the version or commit. We'll acknowledge within 3 business days,
keep you updated, and credit you in the advisory unless you'd rather stay anonymous. Please give us a reasonable
window (90 days by default) to ship a fix before you publish.

## Scope

In scope: this repository (API, worker, CLI, web app, Docker images) and the hosted service at vulntrac.jenatechs.us.

Out of scope: findings in `examples/vulnerable-app/` (it's insecure on purpose), vulnerabilities in the third-party
scanners themselves (report those upstream), denial of service through volume, and social engineering.

When testing the hosted service, use only your own account and data, don't access other users' data, and don't run
automated scanners against it at high volume.

## Supported versions

Only the latest release gets security fixes.
