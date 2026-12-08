import { ArrowRight } from "lucide-react";
import { useEffect, type ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { useSession } from "../auth";
import { Button, Card, PriorityChip } from "../components/ui";

function Step({ n, title, to, cta, children }: { n: number; title: string; to?: string; cta?: string; children: ReactNode }) {
  return (
    <li className="flex gap-4 rounded-lg border border-line bg-surface p-4">
      <span className="code flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-accent/15 font-semibold text-accent-ink" aria-hidden>{n}</span>
      <div className="min-w-0 flex-1 space-y-2 text-sm">
        <h3 className="text-base font-semibold">{title}</h3>
        {children}
        {to && cta && <Link to={to} className="inline-block pt-1"><Button>{cta} <ArrowRight className="h-4 w-4" aria-hidden /></Button></Link>}
      </div>
    </li>
  );
}

const Code = ({ children }: { children: ReactNode }) => (
  <pre className="code overflow-x-auto rounded-md border border-line bg-bg p-3 whitespace-pre">{children}</pre>
);

export default function Guide() {
  const { isDemo, canWrite } = useSession();
  const { hash } = useLocation();
  const q = isDemo ? "?org=demo" : "";
  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.scrollIntoView();
  }, [hash]);
  const write = canWrite && !isDemo;

  return (
    <div className="mx-auto max-w-3xl space-y-8">
      <header>
        <h1 className="text-2xl font-semibold tracking-tight">How to use JenaVulnTrac</h1>
        <p className="mt-1 text-muted">From your first scan to a clean report, step by step. The first time takes about 15 minutes.</p>
      </header>

      <ol className="space-y-3" aria-label="Steps">
        <Step n={1} title="Create a project for each app" to={write ? "/app/projects?new=1" : undefined} cta="Create a project">
          <p>A project is one app or service you own, like your website or your API. Give it a name, then answer two questions:</p>
          <ul className="list-disc space-y-1 pl-5 text-muted">
            <li><b className="text-ink">Internet-facing?</b> Pick yes if anyone on the internet can reach it. Exposed apps get higher priorities.</li>
            <li><b className="text-ink">Business criticality:</b> how bad it would be if this app were breached.</li>
          </ul>
        </Step>

        <Step n={2} title="Add the code to scan" to={write ? `/app/projects${q}` : undefined} cta="Open your projects">
          <p>Open the project, go to the <b>Setup</b> tab, and choose one:</p>
          <ul className="list-disc space-y-1 pl-5 text-muted">
            <li><b className="text-ink">Public Git repo:</b> click <b>Add source</b> and paste the HTTPS URL (GitHub, GitLab or Bitbucket).</li>
            <li><b className="text-ink">Private code:</b> use <b>Upload source code</b> with a .zip of the project. See <a href="#zip">how to zip it safely</a> below.</li>
            <li><b className="text-ink">Container image:</b> click <b>Add source</b>, choose Container, and enter a name like <span className="code">nginx:1.27</span>.</li>
            <li><b className="text-ink">Live website:</b> no source code needed. First prove you own the domain (below), then add it as a Website source. The scan is passive: it looks, it doesn't attack.</li>
          </ul>
          <div id="website" className="scroll-mt-40 rounded-md border border-line bg-bg p-3 text-sm">
            <p className="font-medium">Scanning a live website</p>
            <ol className="mt-1 list-decimal space-y-1 pl-5 text-muted">
              <li>In <b className="text-ink">Settings → Domains</b>, type the domain (for example <span className="code">app.example.com</span>) and press Add.</li>
              <li>It shows a TXT record named <span className="code">_jenavulntrac.app.example.com</span> with a value. Add that record where your DNS lives (IONOS, Cloudflare, GoDaddy).</li>
              <li>Wait a few minutes, press <b className="text-ink">Verify</b>, then add the site to a project as a Website source.</li>
            </ol>
            <p className="mt-2 text-muted">It finds what any visitor could see: missing security headers, unsafe cookies, exposed files and pages that leak errors.
              It only checks pages you can reach without logging in.</p>
          </div>
          <p className="text-muted">We never run your code. Uploaded and cloned code is deleted once the scan finishes.</p>
        </Step>

        <Step n={3} title="Wait for the scan (1 to 3 minutes)">
          <p>The scan page shows each phase: fetching, scanning, analyzing, done. Five tools check your code at the same time:
            dependencies (OSV-Scanner, Trivy), your own code (Opengrep), leaked secrets (Gitleaks) and infrastructure files (Trivy).</p>
          <p className="text-muted">If a tool fails, it's shown in red under <b>Engines</b>. Nothing gets closed automatically in that scan, so you never lose a finding by accident.</p>
        </Step>

        <Step n={4} title="Read the results, most urgent first">
          <p>Start with the project's <b>Fix plan</b> tab. Each row is one package upgrade, and one upgrade often fixes several issues at once.
            Then open the <b>Findings</b> tab. It's already sorted by priority:</p>
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="w-full min-w-[480px] text-sm">
              <thead className="bg-bg text-left text-xs text-muted"><tr>
                <th className="px-3 py-2 font-medium">Priority</th><th className="px-3 py-2 font-medium">What it means</th><th className="px-3 py-2 font-medium">Fix within</th>
              </tr></thead>
              <tbody className="divide-y divide-line">
                <tr><td className="px-3 py-2"><PriorityChip p="P0" /></td><td className="px-3 py-2">Attackers already use it, and your app is exposed</td><td className="px-3 py-2">3 days</td></tr>
                <tr><td className="px-3 py-2"><PriorityChip p="P1" /></td><td className="px-3 py-2">Serious, and easy for an attacker to use</td><td className="px-3 py-2">3 days</td></tr>
                <tr><td className="px-3 py-2"><PriorityChip p="P2" /></td><td className="px-3 py-2">Real risk, but harder to use</td><td className="px-3 py-2">14 days</td></tr>
                <tr><td className="px-3 py-2"><PriorityChip p="P3" /></td><td className="px-3 py-2">Worth fixing during normal work</td><td className="px-3 py-2">60 days</td></tr>
                <tr><td className="px-3 py-2"><PriorityChip p="P4" /></td><td className="px-3 py-2">Low risk or informational</td><td className="px-3 py-2">No deadline</td></tr>
              </tbody>
            </table>
          </div>
          <p className="text-muted">Admins can change these deadlines in <b>Settings → Deadlines</b>. Click any finding to see where it is, why it matters and the version that fixes it.</p>
        </Step>

        <Step n={5} title="Decide on each finding">
          <p>Scanners are cautious, so some findings won't apply to you. On a finding, choose a new state and write one sentence explaining why:</p>
          <ul className="list-disc space-y-1 pl-5 text-muted">
            <li><b className="text-ink">Confirmed:</b> it's real and someone will fix it.</li>
            <li><b className="text-ink">False positive:</b> it isn't real, like a fake key in a test file, or a public key that's meant to be public.</li>
            <li><b className="text-ink">Accept the risk:</b> it's real, but you'll live with it for now. Pick an end date (up to one year) and it re-opens on that date.</li>
            <li><b className="text-ink">Mark fixed:</b> only if you can't re-scan. A new scan closes fixed items for you.</li>
          </ul>
          <p className="text-muted">Every decision goes into the audit log with your name. To hide a whole folder, such as test fixtures, add an ignore rule in <b>Setup → Ignore rules</b>.</p>
        </Step>

        <Step n={6} title="Fix, then scan again">
          <p>Upgrade the packages from the Fix plan and change the flagged code. Then run the scan again: click <b>Scan</b> next to the source, or upload a new zip.</p>
          <p className="text-muted">Findings that are gone get closed automatically. The scan page shows them as <b>Fixed since last scan</b>, and the dashboard's trend chart goes down.</p>
        </Step>

        <Step n={7} title="Keep it running (optional)" to={write ? "/app/settings" : undefined} cta="Open settings">
          <ul className="list-disc space-y-1 pl-5 text-muted">
            <li><b className="text-ink">Scheduled scans:</b> when you add a repo, choose Daily or Weekly. New vulnerabilities in old packages show up on their own.</li>
            <li><b className="text-ink">CI:</b> create a token in <b>Settings → API tokens</b> and copy the step from the project's Setup tab. The build fails on P0/P1 findings or leaked secrets.</li>
            <li><b className="text-ink">Alerts:</b> send new urgent findings to Slack or email in <b>Settings → Notifications</b>.</li>
            <li><b className="text-ink">Reports:</b> download CSV, SARIF or VEX from the buttons at the top of a project.</li>
          </ul>
        </Step>
      </ol>

      <Card title="What the finding types mean">
        <dl className="grid gap-3 text-sm sm:grid-cols-2">
          <div><dt className="font-medium">Dependency</dt><dd className="text-muted">A package you install has a known vulnerability (a CVE). Fix: upgrade to the version shown.</dd></div>
          <div><dt className="font-medium">Code</dt><dd className="text-muted">A risky pattern in your own code, like SQL built from user input. Fix: change the line shown.</dd></div>
          <div><dt className="font-medium">Secret</dt><dd className="text-muted">A password or API key written in the code. Fix: revoke the key, then move it to an environment variable. Removing it from the code isn't enough.</dd></div>
          <div><dt className="font-medium">IaC</dt><dd className="text-muted">A risky setting in a Dockerfile, Terraform or Kubernetes file, like a container running as root.</dd></div>
          <div><dt className="font-medium">Container</dt><dd className="text-muted">Outdated system packages inside a container image. Fix: rebuild on a newer base image.</dd></div>
          <div><dt className="font-medium">KEV tag</dt><dd className="text-muted">Listed by CISA as actively exploited by real attackers. Always handle these first.</dd></div>
        </dl>
      </Card>

      <Card title="How to zip private code safely">
        <div id="zip" className="scroll-mt-40 space-y-3 text-sm">
          <p>Leave out installed packages, build output and your real secrets. Packages make the zip huge, and your <span className="code">.env</span> files
            would show up as leaked secrets. The easiest way, if the project uses git, is to zip only the files git tracks:</p>
          <Code>git archive --format=zip -o my-app.zip HEAD</Code>
          <p className="text-muted">Without git, on Mac or Linux:</p>
          <Code>{`zip -r my-app.zip . -x "node_modules/*" ".next/*" "dist/*" ".git/*" ".env*" "venv/*"`}</Code>
          <p className="text-muted">On Windows without git: copy the project folder, delete <span className="code">node_modules</span>, <span className="code">.next</span>, <span className="code">dist</span> and
            any <span className="code">.env</span> files from the copy, then right-click it and choose <b>Send to → Compressed (zipped) folder</b>. Uploads can be up to 200 MB.</p>
        </div>
      </Card>

      <Card title="Common false alarms">
        <ul className="list-disc space-y-1 pl-5 text-sm text-muted">
          <li>"Secrets" in test files that are clearly fake, or keys that are public by design (site verification keys, publishable Stripe keys).</li>
          <li>Vulnerabilities in packages only used for testing or linting. They never reach your live app, so they're low risk, not zero risk.</li>
          <li>"HTML injection" warnings where the code already escapes the value, or builds text for an email or AI prompt instead of a web page.</li>
        </ul>
        <p className="mt-3 text-sm text-muted">Mark these as <b>False positive</b> with a short reason, so the next person doesn't have to check them again.</p>
      </Card>
    </div>
  );
}
