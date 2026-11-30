import { motion, useReducedMotion } from "motion/react";
import { ArrowRight, Box, Code2, FileCode2, GitBranch, Globe, KeyRound, Lock, Server, ShieldCheck, Terminal } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../auth";
import { Footer, Logo, ThemeToggle } from "../components/Shell";
import { Button, PriorityChip } from "../components/ui";
import { REPO_URL } from "../config";

function Reveal({ children, delay = 0, className }: { children: ReactNode; delay?: number; className?: string }) {
  const reduce = useReducedMotion();
  return (
    <motion.div className={className} initial={{ opacity: 0, y: reduce ? 0 : 14 }} whileInView={{ opacity: 1, y: 0 }}
      viewport={{ once: true, margin: "-60px" }} transition={{ duration: reduce ? 0 : 0.45, delay: reduce ? 0 : delay, ease: "easeOut" }}>
      {children}
    </motion.div>
  );
}

const COVERAGE = [
  { icon: Box, name: "Dependencies", engine: "OSV-Scanner + Trivy", text: "Known CVEs in npm, PyPI, Go, Maven, Cargo, NuGet and more, plus a CycloneDX SBOM." },
  { icon: KeyRound, name: "Secrets", engine: "Gitleaks", text: "API keys and tokens in code and git history. We store a hash, never the secret." },
  { icon: Code2, name: "Code", engine: "Opengrep", text: "Injection, unsafe deserialization, weak crypto and friends, across eight languages." },
  { icon: FileCode2, name: "Infrastructure", engine: "Trivy", text: "Terraform, Kubernetes, Dockerfiles, Helm and CloudFormation misconfigurations." },
  { icon: Server, name: "Containers", engine: "Trivy", text: "OS and library vulnerabilities inside public container images." },
  { icon: Globe, name: "Live websites", engine: "OWASP ZAP", text: "Passive checks on sites you've verified you own. No attack traffic." },
];

const FUNNEL = [
  { n: "253", label: "raw results from five engines" },
  { n: "130", label: "real issues after merging duplicates" },
  { n: "1", label: "list, ordered by exploitation risk" },
];

export default function Landing() {
  const { me } = useSession();
  const signedIn = !!me?.user;
  return (
    <div className="min-h-screen">
      <header className="sticky top-0 z-30 border-b border-line bg-bg/85 backdrop-blur">
        <div className="mx-auto flex h-14 max-w-6xl items-center gap-2 px-4">
          <Logo />
          <nav className="ml-auto flex items-center gap-1 text-sm" aria-label="Site">
            <Link to="/app?org=demo" className="hidden min-h-10 items-center rounded-md px-3 text-muted no-underline hover:text-ink sm:flex">Live demo</Link>
            <a href={REPO_URL} className="hidden min-h-10 items-center rounded-md px-3 text-muted no-underline hover:text-ink sm:flex">GitHub</a>
            <ThemeToggle />
            {signedIn ? <Link to="/app"><Button variant="primary">Open app</Button></Link> : <>
              <Link to="/login" className="flex min-h-10 items-center rounded-md px-3 text-muted no-underline hover:text-ink">Sign in</Link>
              <Link to="/register"><Button variant="primary">Get started</Button></Link>
            </>}
          </nav>
        </div>
      </header>

      <main>
        <section className="mx-auto grid max-w-6xl gap-10 px-4 pt-16 pb-20 lg:grid-cols-[1.1fr_0.9fr] lg:items-center lg:pt-24">
          <Reveal>
            <p className="code mb-4 text-accent-ink">open source · self-hosted or free hosted</p>
            <h1 className="text-4xl leading-[1.08] font-semibold tracking-tight sm:text-5xl">
              Five scanners.<br />One list.<br /><span className="text-accent-ink">Sorted by what attackers use.</span>
            </h1>
            <p className="mt-5 max-w-xl text-lg text-muted">
              JenaVulnTrac runs the open-source security scanners you'd pick yourself, merges what they find, drops the duplicates, and tells you what to fix
              first, using CISA's list of actively exploited flaws and real exploit probability data.
            </p>
            <div className="mt-8 flex flex-wrap gap-3">
              <Link to="/app?org=demo"><Button variant="primary" className="h-11 px-5">Open the live demo <ArrowRight className="h-4 w-4" aria-hidden /></Button></Link>
              <Link to={signedIn ? "/app" : "/register"}><Button className="h-11 px-5">{signedIn ? "Go to your dashboard" : "Scan your repo free"}</Button></Link>
            </div>
            <p className="code mt-6 inline-flex items-center gap-2 rounded-md border border-line bg-surface px-3 py-2 text-muted">
              <Terminal className="h-4 w-4 text-accent-ink" aria-hidden />docker compose up -d
            </p>
          </Reveal>

          <Reveal delay={0.12}>
            <figure className="rounded-xl border border-line bg-surface p-5 shadow-[0_20px_60px_-30px_rgba(0,0,0,0.6)]">
              <figcaption className="code mb-4 flex items-center justify-between text-muted">
                <span>scan · examples/vulnerable-app</span><span className="text-ok">done</span>
              </figcaption>
              <ol className="space-y-3">
                {FUNNEL.map((f, i) => (
                  <li key={f.label} className="flex items-baseline gap-3" style={{ paddingLeft: `${i * 18}px` }}>
                    <span className="code w-14 text-right text-2xl text-ink">{f.n}</span>
                    <span className="text-sm text-muted">{f.label}</span>
                  </li>
                ))}
              </ol>
              <div className="mt-5 space-y-2 border-t border-line pt-4">
                {([
                  ["P1", "OpenSSL buffer overflow in nginx image", "EPSS 89% · 3 days"],
                  ["P1", "Command injection in lodash 4.17.15", "2 tools agree · 3 days"],
                  ["P1", "Exposed secret in config.js", "rotate within 3 days"],
                ] as const).map(([p, t, s]) => (
                  <div key={t} className="flex items-center gap-3 rounded-md bg-bg px-3 py-2">
                    <PriorityChip p={p} /><span className="min-w-0 flex-1 truncate text-sm">{t}</span><span className="hidden text-xs text-muted sm:block">{s}</span>
                  </div>
                ))}
              </div>
              <p className="mt-3 text-xs text-muted">Real results from the public demo's sample app and image.</p>
            </figure>
          </Reveal>
        </section>

        <section className="border-y border-line bg-surface">
          <div className="mx-auto grid max-w-6xl gap-8 px-4 py-16 md:grid-cols-3">
            {[
              ["01", "Scan", "Point it at a public repo, upload a zip, add a container image, or a site you've verified. Or push results from CI with one command."],
              ["02", "Merge", "OSV-Scanner and Trivy report the same CVE? One finding. Five rules flag the same SQL injection? One finding. A line moved? Still the same finding."],
              ["03", "Fix in order", "Each finding gets a priority, a fix-by date and a reason you can read: “In CISA KEV · internet-facing · no login needed → 3 days.”"],
            ].map(([n, h, t], i) => (
              <Reveal key={n} delay={i * 0.06}>
                <p className="code text-accent-ink">{n}</p>
                <h2 className="mt-2 text-xl font-semibold">{h}</h2>
                <p className="mt-2 text-muted">{t}</p>
              </Reveal>
            ))}
          </div>
        </section>

        <section className="mx-auto max-w-6xl px-4 py-20">
          <Reveal>
            <h2 className="text-3xl font-semibold tracking-tight">Priorities you can defend in a meeting</h2>
            <p className="mt-3 max-w-2xl text-muted">The default policy follows the decision table in CISA's Binding Operational Directive 26-04 (June 2026): four
              yes/no questions decide the deadline, not a CVSS score alone. Change the number of days per priority to match your own SLA.</p>
          </Reveal>
          <Reveal delay={0.08} className="mt-8 overflow-x-auto rounded-lg border border-line">
            <table className="w-full min-w-[640px] text-sm">
              <thead className="bg-surface text-left text-xs text-muted">
                <tr><th className="px-4 py-2.5 font-medium">Internet-facing</th><th className="px-4 py-2.5 font-medium">In CISA KEV</th>
                  <th className="px-4 py-2.5 font-medium">Automatable</th><th className="px-4 py-2.5 font-medium">Impact</th>
                  <th className="px-4 py-2.5 font-medium">Priority</th><th className="px-4 py-2.5 font-medium">Fix within</th></tr>
              </thead>
              <tbody className="divide-y divide-line">
                {([["yes", "yes", "any", "total", "P0", "3 days + check for compromise"], ["yes", "no", "yes", "total", "P1", "3 days"],
                  ["no", "yes", "no", "partial", "P2", "14 days"], ["yes", "no", "no", "partial", "P3", "60 days"],
                  ["no", "no", "no", "any", "P4", "next planned upgrade"]] as const).map((r) => (
                  <tr key={r.join()}>{r.slice(0, 4).map((c, i) => <td key={i} className="px-4 py-2.5 text-muted">{c}</td>)}
                    <td className="px-4 py-2.5"><PriorityChip p={r[4]} /></td><td className="px-4 py-2.5">{r[5]}</td></tr>
                ))}
              </tbody>
            </table>
          </Reveal>
          <p className="mt-3 text-xs text-muted">5 of the 16 rows shown. Exploit data: CISA KEV (refreshed hourly) and FIRST EPSS.</p>
        </section>

        <section className="border-y border-line bg-surface">
          <div className="mx-auto max-w-6xl px-4 py-20">
            <Reveal><h2 className="text-3xl font-semibold tracking-tight">What it checks</h2>
              <p className="mt-3 max-w-2xl text-muted">Proven engines, pinned to exact versions and checksums. You get their depth without running six tools by hand.</p></Reveal>
            <div className="mt-10 grid gap-px overflow-hidden rounded-lg border border-line bg-[var(--border)] sm:grid-cols-2 lg:grid-cols-3">
              {COVERAGE.map((c, i) => (
                <Reveal key={c.name} delay={i * 0.04} className="bg-surface p-5">
                  <c.icon className="h-5 w-5 text-accent-ink" aria-hidden />
                  <h3 className="mt-3 font-semibold">{c.name}</h3>
                  <p className="code mt-0.5 text-muted">{c.engine}</p>
                  <p className="mt-2 text-sm text-muted">{c.text}</p>
                </Reveal>
              ))}
            </div>
          </div>
        </section>

        <section className="mx-auto grid max-w-6xl gap-10 px-4 py-20 lg:grid-cols-2">
          <Reveal>
            <h2 className="text-3xl font-semibold tracking-tight">Built like a security tool should be</h2>
            <ul className="mt-6 space-y-4">
              {[
                [Lock, "Your code is never run.", "Repos are shallow-cloned with git hooks disabled, scanned statically, and deleted when the scan ends."],
                [ShieldCheck, "Scanners are pinned by checksum.", "After the March 2026 Trivy supply-chain compromise, every engine binary and image is verified by SHA-256 at build time."],
                [KeyRound, "We don't store your secrets.", "For a leaked credential we keep a hash and its first four characters. The AI assistant never sees the value."],
                [Globe, "No scanning other people's sites.", "Website scans require DNS proof of ownership and block private and cloud-metadata addresses."],
              ].map(([Icon, h, t]) => {
                const I = Icon as typeof Lock;
                return (
                  <li key={h as string} className="flex gap-3">
                    <I className="mt-1 h-5 w-5 shrink-0 text-accent-ink" aria-hidden />
                    <p><span className="font-medium">{h as string}</span> <span className="text-muted">{t as string}</span></p>
                  </li>
                );
              })}
            </ul>
          </Reveal>
          <Reveal delay={0.1}>
            <h2 className="text-3xl font-semibold tracking-tight">Fits your pipeline</h2>
            <p className="mt-3 text-muted">The same engines run in CI. Fail the build on leaked secrets or P0/P1 issues, and see everything in one place.</p>
            <pre className="code mt-6 overflow-x-auto rounded-lg border border-line bg-surface p-4 leading-relaxed whitespace-pre">{`$ jvt scan examples/vulnerable-app --fail-on p0,p1,secret

osv-scanner      124 findings     7.5s  ok
trivy             64 findings     0.3s  ok
trivy-config      32 findings     1.0s  ok
gitleaks           2 findings     0.7s  ok
opengrep          31 findings    46.8s  ok

Policy failed: 29 findings match --fail-on p0,p1,secret`}</pre>
            <p className="mt-3 text-sm text-muted">Already use CodeQL, Snyk or Semgrep? Import their SARIF and get one triage queue.</p>
          </Reveal>
        </section>

        <section className="border-t border-line bg-surface">
          <div className="mx-auto flex max-w-6xl flex-col items-start gap-6 px-4 py-16 md:flex-row md:items-center md:justify-between">
            <div>
              <h2 className="text-2xl font-semibold tracking-tight">Free, and yours to run</h2>
              <p className="mt-2 max-w-xl text-muted">Apache-2.0 licensed. Self-host on a 2 vCPU / 4 GB server with Docker Compose, or use the free hosted version.</p>
            </div>
            <div className="flex flex-wrap gap-3">
              <a href={REPO_URL}><Button className="h-11 px-5"><GitBranch className="h-4 w-4" aria-hidden />View on GitHub</Button></a>
              <Link to={signedIn ? "/app" : "/register"}><Button variant="primary" className="h-11 px-5">{signedIn ? "Open app" : "Create free account"}</Button></Link>
            </div>
          </div>
        </section>
      </main>
      <Footer />
    </div>
  );
}
