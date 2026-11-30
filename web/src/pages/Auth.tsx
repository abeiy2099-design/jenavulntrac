import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, setCsrf, type Me } from "../api";
import { useSession } from "../auth";
import { Footer, Logo, ThemeToggle } from "../components/Shell";
import { Button, ErrorNote, Field, Input } from "../components/ui";

const Github = ({ className }: { className?: string }) => (
  <svg viewBox="0 0 16 16" className={className} fill="currentColor" aria-hidden="true">
    <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
  </svg>
);

function AuthFrame({ title, children, sub }: { title: string; sub?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex min-h-screen flex-col">
      <header className="flex h-14 items-center justify-between px-4"><Logo /><ThemeToggle /></header>
      <main className="flex flex-1 items-start justify-center px-4 pt-[6vh] pb-12">
        <div className="w-full max-w-sm">
          <h1 className="text-2xl font-semibold tracking-tight">{title}</h1>
          {sub && <div className="mt-1 text-sm text-muted">{sub}</div>}
          <div className="mt-6">{children}</div>
        </div>
      </main>
      <Footer />
    </div>
  );
}

function useAfterLogin() {
  const qc = useQueryClient();
  const nav = useNavigate();
  const [params] = useSearchParams();
  return (me: Me) => {
    setCsrf(me.csrf);
    qc.setQueryData(["me"], (prev: Me | undefined) => ({ ...prev, ...me }));
    qc.invalidateQueries({ queryKey: ["me"] });
    if (!me.mfa_required) {
      const next = params.get("next");
      nav(next && next.startsWith("/app") ? next : "/app", { replace: true });
    }
  };
}

export function Login() {
  const { me } = useSession();
  const after = useAfterLogin();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const needMfa = !!me?.user && me.mfa_required;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      after(needMfa ? await api<Me>("/auth/mfa", { body: { code } }) : await api<Me>("/auth/login", { body: { email, password } }));
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };

  if (needMfa) {
    return (
      <AuthFrame title="Two-factor check" sub="Enter the 6-digit code from your authenticator app, or a recovery code.">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Code">{(id) => <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric"
            autoComplete="one-time-code" autoFocus required />}</Field>
          <ErrorNote error={err} />
          <Button variant="primary" busy={busy} className="w-full">Verify</Button>
        </form>
      </AuthFrame>
    );
  }
  return (
    <AuthFrame title="Sign in" sub={<>New here? <Link to="/register">Create a free account</Link></>}>
      {me?.config?.github_login && (
        <>
          <a href="/api/v1/auth/github/start" className="no-underline"><Button className="w-full" type="button"><Github className="h-4 w-4" aria-hidden />Continue with GitHub</Button></a>
          <p className="my-4 text-center text-xs text-muted">or with email</p>
        </>
      )}
      <form onSubmit={submit} className="space-y-4">
        <Field label="Email">{(id) => <Input id={id} type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" required />}</Field>
        <Field label="Password">{(id) => <Input id={id} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required />}</Field>
        <ErrorNote error={err} />
        <Button variant="primary" busy={busy} className="w-full">Sign in</Button>
        <p className="text-center text-sm"><Link to="/forgot">Forgot your password?</Link></p>
      </form>
    </AuthFrame>
  );
}

export function Register() {
  const { me } = useSession();
  const after = useAfterLogin();
  const [form, setForm] = useState({ name: "", email: "", password: "" });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      after(await api<Me>("/auth/register", { body: form }));
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };
  if (me?.config && !me.config.signup) {
    return <AuthFrame title="Sign-up is closed" sub="This instance doesn't accept new accounts. Ask its administrator for access." ><span /></AuthFrame>;
  }
  return (
    <AuthFrame title="Create your account" sub={<>Already have one? <Link to="/login">Sign in</Link></>}>
      {me?.config?.github_login && (
        <>
          <a href="/api/v1/auth/github/start" className="no-underline"><Button className="w-full" type="button"><Github className="h-4 w-4" aria-hidden />Sign up with GitHub</Button></a>
          <p className="my-4 text-center text-xs text-muted">or with email</p>
        </>
      )}
      <form onSubmit={submit} className="space-y-4">
        <Field label="Name">{(id) => <Input id={id} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} autoComplete="name" />}</Field>
        <Field label="Work email">{(id) => <Input id={id} type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} autoComplete="email" required />}</Field>
        <Field label="Password" hint="At least 12 characters. A passphrase works well.">
          {(id) => <Input id={id} type="password" minLength={12} value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="new-password" required />}
        </Field>
        <ErrorNote error={err} />
        <Button variant="primary" busy={busy} className="w-full">Create account</Button>
        <p className="text-xs text-muted">By creating an account you agree to the <Link to="/legal/terms">Terms of Service</Link> and <Link to="/legal/privacy">Privacy Policy</Link>.</p>
      </form>
    </AuthFrame>
  );
}

export function Forgot() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api("/auth/password/forgot", { body: { email } });
      setSent(true);
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthFrame title="Reset your password">
      {sent ? <p className="text-sm text-muted">If an account uses {email}, a reset link is on its way. It works for one hour.</p> : (
        <form onSubmit={submit} className="space-y-4">
          <Field label="Email">{(id) => <Input id={id} type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />}</Field>
          <ErrorNote error={err} />
          <Button variant="primary" busy={busy} className="w-full">Send reset link</Button>
        </form>
      )}
    </AuthFrame>
  );
}

export function ResetPassword() {
  const [params] = useSearchParams();
  const nav = useNavigate();
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      await api("/auth/password/reset", { body: { token: params.get("token") ?? "", password } });
      nav("/login", { replace: true });
    } catch (x) {
      setErr(x);
    } finally {
      setBusy(false);
    }
  };
  return (
    <AuthFrame title="Choose a new password" sub="This signs you out everywhere else.">
      <form onSubmit={submit} className="space-y-4">
        <Field label="New password" hint="At least 12 characters.">{(id) => <Input id={id} type="password" minLength={12} value={password}
          onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" required />}</Field>
        <ErrorNote error={err} />
        <Button variant="primary" busy={busy} className="w-full">Save password</Button>
      </form>
    </AuthFrame>
  );
}

export function VerifyEmail() {
  const [params] = useSearchParams();
  const qc = useQueryClient();
  const [state, setState] = useState<"working" | "ok" | "error">("working");
  useEffect(() => {
    api("/auth/verify-email", { body: { token: params.get("token") ?? "" } })
      .then(() => { setState("ok"); qc.invalidateQueries({ queryKey: ["me"] }); })
      .catch(() => setState("error"));
  }, [params, qc]);
  return (
    <AuthFrame title={state === "ok" ? "Email confirmed" : state === "error" ? "Link expired" : "Confirming…"}>
      {state === "ok" && <Link to="/app"><Button variant="primary">Open JenaVulnTrac</Button></Link>}
      {state === "error" && <p className="text-sm text-muted">This link is invalid or has expired. Sign in and request a new one from Settings.</p>}
    </AuthFrame>
  );
}
