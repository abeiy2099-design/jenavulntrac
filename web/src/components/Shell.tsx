import { useQueryClient } from "@tanstack/react-query";
import { BookOpen, FolderGit2, LayoutDashboard, ListChecks, LogOut, Menu, Moon, Settings, ShieldCheck, Sun, X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Link, NavLink, Navigate, Outlet, useLocation, useNavigate } from "react-router-dom";
import { api } from "../api";
import { REPO_URL } from "../config";
import { useSession } from "../auth";
import { Button, Spinner, cx } from "./ui";

export function Logo({ small }: { small?: boolean }) {
  return (
    <Link to="/" className="flex items-center gap-2 text-ink no-underline" aria-label="JenaVulnTrac home">
      <img src="/favicon.svg" alt="" className={small ? "h-6 w-6" : "h-7 w-7"} />
      <span className="font-semibold tracking-tight">Jena<span className="text-accent-ink">VulnTrac</span></span>
    </Link>
  );
}

export function ThemeToggle() {
  const [theme, setTheme] = useState<string | null>(() => {
    try {
      return localStorage.getItem("jvt.theme");
    } catch {
      return null;
    }
  });
  useEffect(() => {
    if (theme) document.documentElement.dataset.theme = theme;
  }, [theme]);
  const isLight = theme ? theme === "light" : window.matchMedia("(prefers-color-scheme: light)").matches;
  const next = isLight ? "dark" : "light";
  return (
    <button aria-label={`Switch to ${next} theme`} onClick={() => {
      setTheme(next);
      try { localStorage.setItem("jvt.theme", next); } catch { /* per-page only */ }
    }} className="flex h-10 w-10 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-ink">
      {isLight ? <Moon className="h-4 w-4" aria-hidden /> : <Sun className="h-4 w-4" aria-hidden />}
    </button>
  );
}

export function Footer() {
  return (
    <footer className="border-t border-line px-4 py-6 text-xs text-muted">
      <div className="mx-auto flex max-w-6xl flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <p>JENA Tech and Sport Consulting LLC · Katy, Texas · Open source under Apache-2.0</p>
        <nav aria-label="Legal" className="flex flex-wrap gap-x-4 gap-y-1">
          <Link to="/legal/privacy" className="text-muted hover:text-ink">Privacy</Link>
          <Link to="/legal/terms" className="text-muted hover:text-ink">Terms</Link>
          <Link to="/legal/refunds" className="text-muted hover:text-ink">Refunds</Link>
          <Link to="/legal/cookies" className="text-muted hover:text-ink">Cookies</Link>
          <a href={REPO_URL} className="text-muted hover:text-ink">GitHub</a>
        </nav>
      </div>
    </footer>
  );
}

const NAV = [
  { to: "/app", label: "Dashboard", icon: LayoutDashboard, end: true },
  { to: "/app/projects", label: "Projects", icon: FolderGit2 },
  { to: "/app/findings", label: "Findings", icon: ListChecks },
  { to: "/app/guide", label: "How to use", icon: BookOpen },
  { to: "/app/settings", label: "Settings", icon: Settings, auth: true },
];

export function AppShell() {
  const { me, loading, org, setOrgId, isDemo } = useSession();
  const [open, setOpen] = useState(false);
  const loc = useLocation();
  const nav = useNavigate();
  const qc = useQueryClient();
  useEffect(() => setOpen(false), [loc.pathname]);

  if (loading) return <Spinner />;
  if (me?.user && me.mfa_required) return <Navigate to="/login" replace />;
  if (!me?.user && !isDemo) return <Navigate to={`/login?next=${encodeURIComponent(loc.pathname)}`} replace />;
  if (!org) return <Spinner label="Loading workspace" />;

  const logout = async () => {
    await api("/auth/logout", { method: "POST" });
    qc.clear();
    nav("/");
  };
  const keep = isDemo ? "?org=demo" : "";

  const sidebar: ReactNode = (
    <div className="flex h-full flex-col gap-4 p-3">
      <div className="flex h-10 items-center justify-between px-1"><Logo small /></div>
      {me?.user && me.orgs.length > 0 && (
        <label className="block px-1 text-xs text-muted">
          <span className="sr-only">Workspace</span>
          <select value={isDemo ? "demo" : org.id} onChange={(e) => {
            if (e.target.value === "demo") nav("/app?org=demo");
            else { setOrgId(e.target.value); nav("/app"); }
          }} className="mt-1 w-full min-h-10 rounded-md border border-line bg-bg px-2 text-sm text-ink">
            {me.orgs.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
            {me.demo_org_id && <option value="demo">Public demo (read-only)</option>}
          </select>
        </label>
      )}
      <nav aria-label="Main" className="flex flex-col gap-0.5">
        {NAV.filter((n) => !n.auth || me?.user).map((n) => (
          <NavLink key={n.to} to={n.to + keep} end={n.end}
            className={({ isActive }) => cx("flex min-h-10 items-center gap-2.5 rounded-md px-2.5 text-sm no-underline transition-colors",
              isActive ? "bg-surface-2 text-ink" : "text-muted hover:bg-surface-2 hover:text-ink")}>
            <n.icon className="h-4 w-4" aria-hidden />{n.label}
          </NavLink>
        ))}
      </nav>
      <div className="mt-auto space-y-2 px-1">
        {me?.user ? (
          <div className="flex items-center justify-between gap-2">
            <div className="min-w-0">
              <p className="truncate text-sm">{me.user.name}</p>
              <p className="truncate text-xs text-muted">{me.user.email}</p>
            </div>
            <button onClick={logout} aria-label="Sign out" className="flex h-10 w-10 shrink-0 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-ink">
              <LogOut className="h-4 w-4" aria-hidden />
            </button>
          </div>
        ) : (
          <Link to="/register"><Button variant="primary" className="w-full">Create free account</Button></Link>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen md:grid md:grid-cols-[232px_1fr]">
      <div className="hidden border-r border-line bg-surface md:block"><aside className="sticky top-0 h-screen">{sidebar}</aside></div>
      {open && (
        <div className="fixed inset-0 z-40 bg-black/60 md:hidden" onClick={() => setOpen(false)}>
          <aside className="h-full w-64 border-r border-line bg-surface" onClick={(e) => e.stopPropagation()}>{sidebar}</aside>
        </div>
      )}
      <div className="flex min-w-0 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b border-line bg-bg/90 px-4 backdrop-blur">
          <button className="flex h-10 w-10 items-center justify-center rounded-md text-muted hover:bg-surface-2 md:hidden"
            aria-label={open ? "Close menu" : "Open menu"} onClick={() => setOpen(!open)}>
            {open ? <X className="h-5 w-5" aria-hidden /> : <Menu className="h-5 w-5" aria-hidden />}
          </button>
          <p className="truncate text-sm text-muted">{org.name}</p>
          <div className="ml-auto flex items-center gap-1"><ThemeToggle /></div>
        </header>
        {isDemo && (
          <div className="flex flex-wrap items-center gap-2 border-b border-line bg-accent/10 px-4 py-2 text-sm">
            <ShieldCheck className="h-4 w-4 text-accent-ink" aria-hidden />
            <span>You're viewing the public demo: real scans of an intentionally vulnerable sample app. It's read-only.</span>
            {!me?.user && <Link to="/register" className="font-medium">Create a free account to scan your own code →</Link>}
          </div>
        )}
        {me?.user && !me.user.email_verified && !isDemo && (
          <div className="border-b border-line bg-surface-2 px-4 py-2 text-sm text-muted">Check your inbox to confirm your email address.</div>
        )}
        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6"><Outlet /></main>
        <Footer />
      </div>
    </div>
  );
}
