# Rule licenses

JenaVulnTrac bundles two rule sets for the Opengrep SAST engine. Every pack's license is listed here so anyone
redistributing JenaVulnTrac knows what they are shipping.

| Pack | Path in image | Source | License |
|---|---|---|---|
| JenaVulnTrac rules | `/opt/jvt/rules/jenavulntrac` | this repo, `rules/jenavulntrac/` | Apache-2.0 |
| Opengrep community rules (security rules only, for Python, JS, TS, Go, Java, PHP, Ruby, C#) | `/opt/jvt/rules/opengrep-rules` | github.com/opengrep/opengrep-rules @ `f1d2b562b414783763fd02a6ed2736eaed622efa` (fork of semgrep-rules, 2024-12-13) | LGPL-2.1 **with the Commons Clause** |

## What the Commons Clause means for you

The Opengrep community rules are a snapshot of semgrep-rules from before Semgrep's December 2024 license change.
That snapshot's LICENSE file is LGPL-2.1 plus the Commons Clause, which forbids *selling* a product or service
whose value comes substantially from those rules (including paid hosting).

- Running JenaVulnTrac yourself, for your own code, free or inside your company: fine.
- The free public demo at vulntrac.jenatechs.us: fine (no fee is charged).
- Selling hosted JenaVulnTrac, or charging for scanning: remove `/opt/jvt/rules/opengrep-rules` (build with
  `--build-arg BUNDLE_COMMUNITY_RULES=false`) and use only Apache-2.0 rules or rules you own.

Semgrep's current registry rules (Semgrep Rules License v1.0) are never downloaded or bundled.
