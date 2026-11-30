// Built from the JENA master legal set (C:\JenaTechs\_shared\legal, 2026-10-27) with facts true for JenaVulnTrac:
// free service, no billing, essential cookies only, self-hosted on Hetzner, BYO AI provider. Lawyer review: pending.
import type { ReactNode } from "react";
import { Link, Navigate, useParams } from "react-router-dom";
import { Footer, Logo, ThemeToggle } from "../components/Shell";

const UPDATED = "November 29, 2026";
const MAIL = "info@jenatechs.com";
const Contact = () => (
  <><h2>Contact</h2><p>JENA Tech and Sport Consulting LLC<br />Katy, Texas 77494<br />{MAIL} · 571-502-7567</p></>
);

const Privacy = () => (
  <>
    <p>This policy explains what personal data JENA Tech and Sport Consulting LLC ("JENA," "we," "us") collects through JenaVulnTrac at
      vulntrac.jenatechs.us, why we collect it, who we share it with, and the choices you have. JENA is a small business based in Katy, Texas 77494.
      If you have a question, email us at {MAIL}.</p>
    <p>JenaVulnTrac is also open-source software. If you run your own copy, this policy does not apply to it: whoever runs that copy is responsible for the data in it.</p>
    <h2>What we collect</h2>
    <p><strong>Information you give us.</strong></p>
    <ul>
      <li>Account details: your name, email address and password. We store passwords only as a secure hash (Argon2id), never in plain text. If you sign in with GitHub, we receive your GitHub user ID, name and verified email.</li>
      <li>Messages you send us, such as support emails.</li>
    </ul>
    <p><strong>Information JenaVulnTrac needs to work.</strong></p>
    <ul>
      <li>Projects and what you ask us to scan: repository URLs, container image names, website addresses and verified domains.</li>
      <li>Source code you upload or that we clone to scan. It is deleted from our server as soon as each scan finishes. We keep only the results.</li>
      <li>Scan results: findings, file paths, package names and versions, and short code snippets (up to 10 lines) with likely secrets masked. For leaked credentials we keep only the first 4 characters and a one-way hash, never the full value.</li>
      <li>Your triage decisions, comments and assignments, and an audit log of security-relevant actions with the IP address they came from.</li>
      <li>Settings you add, such as an AI provider key or a notification webhook. These are stored encrypted.</li>
    </ul>
    <p><strong>Information collected automatically.</strong></p>
    <ul>
      <li>Basic technical data: IP address, browser type and the time of each request, recorded in server logs to keep the service secure and working.</li>
      <li>Cookies. See our <Link to="/legal/cookies">Cookie Policy</Link>.</li>
    </ul>
    <p>We do not knowingly collect sensitive data such as health information, Social Security numbers or precise location. Please don't upload it.</p>
    <h2>How we use it</h2>
    <ul>
      <li>to create and run your account and provide the features you ask for;</li>
      <li>to send account emails (confirmation, password reset) and the alerts you turn on;</li>
      <li>to keep the service secure, find bugs and prevent abuse, including enforcing scan limits;</li>
      <li>to improve the product, using usage data that we look at in aggregate;</li>
      <li>to meet legal duties and respond to valid legal requests.</li>
    </ul>
    <p>We do not send marketing email from JenaVulnTrac. If you are in the European Economic Area or the UK, our legal bases are performing our contract with you,
      our legitimate interest in running a secure and useful service, and legal obligations.</p>
    <h2>AI features</h2>
    <p>The AI assistant is off until an admin of your workspace connects an AI provider with their own key (Anthropic Claude) or their own model (Ollama).
      When someone asks it about a finding, we send that finding's details and a short code snippet to the provider you chose, under your account with them.
      We never send leaked secret values. We don't use your content to train AI models. AI output can be wrong; review it before you rely on it.</p>
    <h2>Who we share it with</h2>
    <p>We do not sell your personal data, and we do not share it with advertisers for targeted advertising.</p>
    <p>We share personal data only with:</p>
    <ul>
      <li><strong>Service providers</strong> who run parts of the service for us: server hosting (Hetzner Online), email delivery (Resend), and GitHub if you sign in with it. They may use the data only to provide their service.</li>
      <li><strong>The AI provider your workspace chose</strong>, as described above.</li>
      <li><strong>Authorities</strong>, when the law requires it or to protect the rights, safety or property of our users, JENA or others.</li>
      <li><strong>A buyer or successor</strong>, if JENA is merged or sold. This policy would continue to protect your data.</li>
    </ul>
    <p>To check for vulnerabilities we query public databases (OSV.dev, FIRST EPSS, CISA KEV, the Trivy database) with package names, versions and CVE IDs. These lookups contain no personal data.</p>
    <h2>How long we keep it</h2>
    <p>On the free hosted service, scans and findings are deleted 30 days after they were last seen. Account data is kept while your account is open, and deleted
      when you delete your account (Settings → Account), apart from records we must keep by law. Server logs are kept for no more than 90 days.</p>
    <h2>How we protect it</h2>
    <p>Data is encrypted in transit (HTTPS). Passwords are hashed; API tokens are stored as hashes; AI keys, webhook URLs and two-factor secrets are encrypted.
      Scanned code is never executed. Access is limited to the people who need it. No system is perfectly secure. If a breach affects your personal data,
      we will tell you and the authorities as the law requires. Under Texas law, that is within 60 days.</p>
    <h2>Your rights and choices</h2>
    <p>Wherever you live, you can see, correct, export and delete your data. You can export everything in Settings → Account → Export my data, and delete your
      account there too. Residents of states with privacy laws (including Texas, California, Colorado, Connecticut, Virginia and others) and of the EEA and UK may have
      more rights, including the right to appeal our decision. Email {MAIL} with "Privacy request" in the subject. We may need to confirm your identity.
      We answer within 45 days, and we won't treat you differently for using these rights. If you're not satisfied, you can contact your state attorney general
      or, in the EEA and UK, your data protection authority.</p>
    <h2>Children</h2>
    <p>JenaVulnTrac is for adults and businesses. It is not meant for anyone under 18, and we don't knowingly collect data from children under 13.
      If you think a child gave us personal data, email us and we will delete it.</p>
    <h2>Where data is stored</h2>
    <p>JENA is in the United States. The hosted service runs on servers rented from Hetzner Online, and your data may be processed in the European Union
      or the United States. By using JenaVulnTrac from another country, you understand that your data will be transferred there.</p>
    <h2>Changes to this policy</h2>
    <p>If we make a material change, we will update the date above and tell account holders by email or in the app before it takes effect.</p>
    <Contact />
  </>
);

const Terms = () => (
  <>
    <p>These terms are an agreement between you and JENA Tech and Sport Consulting LLC ("JENA," "we," "us"), a Texas limited liability company, for your use of
      the hosted JenaVulnTrac service at vulntrac.jenatechs.us (the "Service"). By creating an account or using the Service, you agree to these terms, our{" "}
      <Link to="/legal/privacy">Privacy Policy</Link>, our <Link to="/legal/refunds">Refund Policy</Link> and our <Link to="/legal/cookies">Cookie Policy</Link>.
      If you use the Service for a company, you confirm that you can bind that company to these terms. If you don't agree, please don't use the Service.</p>
    <p>The JenaVulnTrac source code is licensed separately under the Apache License 2.0. These terms cover only the hosted Service, not copies you run yourself.</p>
    <h2>1. Who can use it</h2>
    <p>You must be at least 18 and able to enter a contract. Give us true account details and keep them up to date. You are responsible for your password and
      for everything that happens under your account. Tell us right away at {MAIL} if you think someone else has used it.</p>
    <h2>2. The Service is free</h2>
    <p>The hosted Service is free and has usage limits (for example, number of projects, scans per day and how long results are kept). We may change those
      limits, and we will show the current limits in the app. There are no paid plans, so nothing renews and nothing is charged.</p>
    <h2>3. Scan only what you are allowed to scan</h2>
    <ul>
      <li>Only scan code, images and websites that you own or have written permission to test.</li>
      <li>Website scans run only against domains you verify through DNS, and only as a passive scan. Don't try to get around domain verification or scan limits.</li>
      <li>You are responsible for making sure your scans are lawful and authorized.</li>
    </ul>
    <h2>4. Acceptable use</h2>
    <p>Don't use the Service to:</p>
    <ul>
      <li>break any law or anyone else's rights, including privacy and intellectual property rights;</li>
      <li>attack, probe or scan systems you don't own or aren't authorized to test;</li>
      <li>upload malware, or try to break into, overload or abuse the Service or the servers it runs on;</li>
      <li>share your account or resell the Service without our written OK;</li>
      <li>upload other people's sensitive personal data without a lawful reason.</li>
    </ul>
    <p>We may suspend or close an account that breaks these rules, with notice when it's practical. If you find a security problem in JenaVulnTrac itself,
      please report it privately as described in the project's SECURITY.md.</p>
    <h2>5. Your content</h2>
    <p>You keep ownership of everything you upload or create in the Service ("Your Content"). You give JENA a limited permission to host, process and display
      Your Content only so that we can run the Service for you. You confirm that you have the right to upload Your Content.</p>
    <h2>6. Scan results, AI output and your decisions</h2>
    <p>Scanners miss things and report things that aren't real. Priorities and fix-by dates are estimates based on public data. AI explanations and fix suggestions
      can be incomplete or wrong. <strong>A clean scan does not mean your software is secure, and you are responsible for reviewing results and for every change
      and decision you make.</strong> The Service is a tool, not professional security, legal or compliance advice.</p>
    <h2>7. Our property</h2>
    <p>The JenaVulnTrac name and logo belong to JENA. The software is available under the Apache License 2.0, which governs your rights to the code.</p>
    <h2>8. Third-party services</h2>
    <p>The Service uses services run by others (for example GitHub, AI providers you connect, and public vulnerability databases). Their own terms apply to them,
      and JENA is not responsible for them or for their availability.</p>
    <h2>9. Ending the agreement</h2>
    <p>You can stop using the Service and delete your account at any time. We may end or suspend your access if you break these terms, if the law requires it,
      or if we stop offering the Service. If we stop the Service, we will give reasonable notice so you can export your data.</p>
    <h2>10. No warranty</h2>
    <p>The Service is provided <strong>"as is" and "as available."</strong> To the fullest extent the law allows, JENA disclaims all warranties, express or implied,
      including merchantability, fitness for a particular purpose, accuracy and non-infringement. We don't promise that the Service will be uninterrupted,
      error-free, or that it will find every vulnerability.</p>
    <h2>11. Limit of liability</h2>
    <p>To the fullest extent the law allows, JENA will not be liable for any indirect, incidental, special, consequential or punitive damages, or for lost profits,
      revenue, data or business opportunities, including losses from a security incident, even if we were told they were possible. JENA's total liability for all
      claims related to the Service is limited to $100. Some places don't allow some of these limits, so they may not fully apply to you.</p>
    <h2>12. Indemnity</h2>
    <p>You agree to defend and hold JENA harmless from claims, losses and costs (including reasonable attorneys' fees) that come from Your Content, your scans,
      your misuse of the Service, or your breaking these terms or the law.</p>
    <h2>13. Disputes</h2>
    <p>Please contact us first at {MAIL}. These terms are governed by the laws of the State of Texas, without regard to its conflict-of-law rules. Any lawsuit must
      be brought in the state or federal courts located in <strong>Fort Bend County, Texas</strong>, and you and JENA agree to those courts' jurisdiction. Either side
      may instead bring a qualifying claim in small-claims court. Any claim must be brought within one year after it arose, unless the law requires a longer period.</p>
    <h2>14. Changes to these terms</h2>
    <p>If a change is material, we will email account holders or show a notice in the app at least 15 days before it takes effect. If you keep using the Service
      after that, you accept the new terms.</p>
    <h2>15. Other terms</h2>
    <p>These terms, together with the policies linked above, are the whole agreement between you and JENA about the Service. If a court finds part of them
      unenforceable, the rest still applies. You may not transfer these terms without our consent. We may transfer them to a successor of our business.</p>
    <Contact />
  </>
);

const Refunds = () => (
  <>
    <p>The hosted JenaVulnTrac service is free. There are no plans, trials or subscriptions, and we never ask for a card, so there is nothing to refund.</p>
    <p>If we ever offer a paid plan, we will publish its trial, renewal and refund terms here before anyone can buy it.</p>
    <p>If you were ever charged by someone claiming to sell JenaVulnTrac on our behalf, email {MAIL}. We don't authorize anyone to do that.</p>
    <Contact />
  </>
);

const Cookies = () => (
  <>
    <p>This policy explains how JenaVulnTrac at vulntrac.jenatechs.us uses cookies and similar technologies, such as local storage.</p>
    <h2>What cookies are</h2>
    <p>Cookies are small files a website stores in your browser. Some are needed for the site to work. Others help a business understand how the site is used or show ads.</p>
    <h2>Cookies we use</h2>
    <p>JenaVulnTrac uses only essential cookies and browser storage. We use no analytics, advertising or tracking cookies, so we don't show a cookie banner.</p>
    <ul>
      <li><strong>__Host-jvt_session</strong>: keeps you signed in. Set when you sign in, expires after 30 days or when you sign out. Not readable by page scripts.</li>
      <li><strong>jvt_oauth</strong>: protects GitHub sign-in against forgery. Lasts 10 minutes, only during sign-in with GitHub.</li>
      <li><strong>Local storage "jvt.org" and "jvt.theme"</strong>: remember which workspace you were viewing and your light/dark choice, on this browser only.</li>
    </ul>
    <h2>Your choices</h2>
    <ul>
      <li>Essential cookies can't be switched off in our settings, because the Service doesn't work without them. You can block them in your browser, but then sign-in will stop working.</li>
      <li>If we ever add non-essential cookies, they will load only after you click "Accept" in a cookie banner with an equal "Reject" button, and we will treat the Global Privacy Control signal as a "Reject."</li>
      <li>You can delete cookies and site data in your browser settings at any time.</li>
    </ul>
    <h2>Changes</h2>
    <p>If we start using a new kind of cookie, we will update this page and, if the cookie is not essential, ask for your consent first.</p>
    <h2>Contact</h2>
    <p>Questions: {MAIL}. See also our <Link to="/legal/privacy">Privacy Policy</Link>.</p>
  </>
);

const PAGES: Record<string, { title: string; body: () => ReactNode }> = {
  privacy: { title: "Privacy Policy", body: Privacy }, terms: { title: "Terms of Service", body: Terms },
  refunds: { title: "Refund Policy", body: Refunds }, cookies: { title: "Cookie Policy", body: Cookies },
};

export default function Legal() {
  const { page = "" } = useParams();
  const p = PAGES[page];
  if (!p) return <Navigate to="/legal/privacy" replace />;
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex h-14 items-center justify-between border-b border-line px-4"><Logo /><ThemeToggle /></header>
      <main className="mx-auto w-full max-w-3xl flex-1 px-4 py-10">
        <h1 className="text-3xl font-semibold tracking-tight">{p.title}</h1>
        <p className="mt-1 text-sm text-muted">Last updated: {UPDATED}</p>
        <article className="prose-legal mt-6">{p.body()}</article>
      </main>
      <Footer />
    </div>
  );
}
