import { useQuery } from "@tanstack/react-query";
import { motion, useReducedMotion } from "motion/react";
import { ArrowRight, FolderPlus } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { api, type Priority, type Scan } from "../api";
import { useSession } from "../auth";
import { PriorityBars, TrendChart } from "../components/charts";
import { Button, Card, Empty, ErrorNote, Spinner, TYPE_LABEL, Tag, timeAgo } from "../components/ui";

interface Dash {
  open_total: number; by_priority: Partial<Record<Priority, number>>; by_type: Record<string, number>; overdue: number;
  in_kev: number; fixed_90d: number; mttr_days: number | null; trend: { date: string; new: number; fixed: number }[];
  projects: number; top_projects: { id: string; name: string; open: number; urgent: number }[];
  recent_scans: { id: string; project: string; project_id: string; status: string; created_at: string; stats: Scan["stats"] }[];
  noise_reduction: number | null;
}

function Stat({ label, value, hint, tone }: { label: string; value: string | number; hint?: string; tone?: "danger" }) {
  return (
    <div className="rounded-lg border border-line bg-surface px-4 py-3">
      <p className="text-xs text-muted">{label}</p>
      <p className={`code mt-1 text-2xl font-medium ${tone === "danger" && value ? "text-danger" : ""}`}>{value}</p>
      {hint && <p className="mt-0.5 text-xs text-muted">{hint}</p>}
    </div>
  );
}

export default function Dashboard() {
  const { org, canWrite, isDemo } = useSession();
  const nav = useNavigate();
  const reduce = useReducedMotion();
  const q = isDemo ? "?org=demo" : "";
  const { data, isLoading, error } = useQuery({ queryKey: ["dashboard", org?.id], queryFn: () => api<Dash>(`/orgs/${org!.id}/dashboard`),
    enabled: !!org, refetchInterval: 30_000 });
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Spinner />;

  if (!data.projects) {
    return (
      <div className="mx-auto max-w-2xl py-10">
        <h1 className="text-2xl font-semibold tracking-tight">Start with one project</h1>
        <p className="mt-2 text-muted">A project is an app or service you own. Point it at a public Git repo, upload a zip, add a
          container image, or a website you've verified. The first scan usually takes one to three minutes.</p>
        {canWrite ? (
          <Link to="/app/projects?new=1"><Button variant="primary" className="mt-6"><FolderPlus className="h-4 w-4" aria-hidden />Create a project</Button></Link>
        ) : <Empty title="No projects yet" />}
        <p className="mt-8 text-sm text-muted">Want to see results first? <Link to="/app?org=demo">Open the public demo</Link>.</p>
      </div>
    );
  }

  const fade = (i: number) => ({ initial: { opacity: 0, y: reduce ? 0 : 6 }, animate: { opacity: 1, y: 0 },
    transition: { duration: reduce ? 0 : 0.25, delay: reduce ? 0 : i * 0.04 } });

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Dashboard</h1>
          <p className="text-sm text-muted">What needs fixing, in the order it needs fixing.</p>
        </div>
        <Link to={`/app/findings${q}`}><Button>All findings <ArrowRight className="h-4 w-4" aria-hidden /></Button></Link>
      </div>

      <motion.div {...fade(0)} className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        <Stat label="Open findings" value={data.open_total} hint={`${data.projects} project${data.projects === 1 ? "" : "s"}`} />
        <Stat label="Past fix-by date" value={data.overdue} tone="danger" hint="against your SLA" />
        <Stat label="Exploited in the wild" value={data.in_kev} tone="danger" hint="listed in CISA KEV" />
        <Stat label="Mean time to fix" value={data.mttr_days !== null ? `${data.mttr_days}d` : "—"} hint={`${data.fixed_90d} fixed in 90 days`} />
        <Stat label="Noise removed" value={data.noise_reduction !== null ? `${Math.round(data.noise_reduction * 100)}%` : "—"}
          hint="duplicates merged across tools" />
      </motion.div>

      <div className="grid gap-4 lg:grid-cols-3">
        <motion.div {...fade(1)} className="lg:col-span-1">
          <Card title="Open by priority">
            <PriorityBars data={data.by_priority} onPick={(p) => nav(`/app/findings?priority=${p}${isDemo ? "&org=demo" : ""}`)} />
            <div className="mt-4 flex flex-wrap gap-1.5">
              {Object.entries(data.by_type).map(([t, n]) => <Tag key={t}>{TYPE_LABEL[t] ?? t} <span className="code">{n}</span></Tag>)}
            </div>
          </Card>
        </motion.div>
        <motion.div {...fade(2)} className="lg:col-span-2">
          <Card title="New vs fixed, last 30 days"><TrendChart data={data.trend} /></Card>
        </motion.div>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Riskiest projects">
          <ul className="divide-y divide-line">
            {data.top_projects.map((p) => (
              <li key={p.id}>
                <Link to={`/app/projects/${p.id}${q}`} className="flex min-h-11 items-center justify-between gap-3 py-2 text-ink no-underline hover:text-accent-ink">
                  <span className="truncate">{p.name}</span>
                  <span className="flex shrink-0 gap-2 text-xs text-muted">
                    {p.urgent > 0 && <span className="code" style={{ color: "var(--p1)" }}>{p.urgent} urgent</span>}
                    <span className="code">{p.open} open</span>
                  </span>
                </Link>
              </li>
            ))}
            {!data.top_projects.length && <li className="py-2 text-sm text-muted">Nothing open. Nice.</li>}
          </ul>
        </Card>
        <Card title="Recent scans">
          <ul className="divide-y divide-line">
            {data.recent_scans.map((s) => (
              <li key={s.id}>
                <Link to={`/app/scans/${s.id}${q}`} className="flex min-h-11 items-center justify-between gap-3 py-2 text-ink no-underline hover:text-accent-ink">
                  <span className="min-w-0">
                    <span className="block truncate">{s.project}</span>
                    <span className="text-xs text-muted">{timeAgo(s.created_at)}{s.stats?.new !== undefined && ` · ${s.stats.new} new · ${s.stats.fixed ?? 0} fixed`}</span>
                  </span>
                  <Tag tone={s.status === "done" ? "ok" : s.status === "failed" ? "danger" : "accent"}>{s.status}</Tag>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      </div>
    </div>
  );
}
