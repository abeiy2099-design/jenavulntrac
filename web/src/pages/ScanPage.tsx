import { useQuery } from "@tanstack/react-query";
import { ArrowLeft, CheckCircle2, CircleDashed, Loader2, XCircle } from "lucide-react";
import { Link, useParams } from "react-router-dom";
import { api, type Scan } from "../api";
import { useSession } from "../auth";
import { PriorityBars } from "../components/charts";
import { Card, ErrorNote, Spinner, TYPE_LABEL, Tag, cx, timeAgo } from "../components/ui";

const PHASES = ["queued", "fetching", "scanning", "analyzing", "done"];

export default function ScanPage() {
  const { id } = useParams();
  const { isDemo } = useSession();
  const { data: s, isLoading, error } = useQuery({
    queryKey: ["scan", id], queryFn: () => api<Scan>(`/scans/${id}`),
    refetchInterval: (q) => (q.state.data && ["queued", "running"].includes(q.state.data.status) ? 2000 : false),
  });
  if (isLoading) return <Spinner />;
  if (error || !s) return <ErrorNote error={error ?? new Error("Not found")} />;
  const q = isDemo ? "?org=demo" : "";
  const live = ["queued", "running"].includes(s.status);
  const at = PHASES.indexOf(s.status === "done" ? "done" : s.phase);
  const st = s.stats ?? {};

  return (
    <div className="space-y-5">
      <Link to={`/app/projects/${s.project_id}${q}`} className="inline-flex items-center gap-1 text-sm text-muted no-underline hover:text-ink"><ArrowLeft className="h-4 w-4" aria-hidden />Project</Link>
      <header>
        <h1 className="text-xl font-semibold tracking-tight">Scan of <span className="code text-base">{s.source_label || "results"}</span></h1>
        <p className="text-sm text-muted">Started {timeAgo(s.started_at ?? s.created_at)} · {s.trigger}{s.commit_sha && <> · commit <span className="code">{s.commit_sha.slice(0, 10)}</span></>}</p>
      </header>

      {s.status !== "failed" && s.trigger !== "import" && s.trigger !== "ci" && (
        <ol className="flex flex-wrap gap-2" aria-label="Scan progress">
          {PHASES.slice(1).map((p, i) => {
            const done = at > i + 1 || s.status === "done";
            const current = live && at === i + 1;
            return (
              <li key={p} className={cx("flex min-h-9 items-center gap-1.5 rounded-md border px-3 text-sm capitalize",
                done ? "border-line text-ink" : current ? "border-accent text-ink" : "border-line text-muted")}>
                {done ? <CheckCircle2 className="h-4 w-4 text-ok" aria-hidden /> : current ? <Loader2 className="h-4 w-4 animate-spin text-accent-ink" aria-hidden /> : <CircleDashed className="h-4 w-4" aria-hidden />}
                {p}
              </li>
            );
          })}
        </ol>
      )}
      <div aria-live="polite" className="sr-only">{live ? `Scan ${s.phase}` : `Scan ${s.status}`}</div>
      {s.error && <ErrorNote error={new Error(s.error)} />}

      {s.status === "done" && (
        <div className="grid gap-4 lg:grid-cols-3">
          <Card title="Result">
            <dl className="grid grid-cols-2 gap-3 text-sm">
              <div><dt className="text-xs text-muted">Raw tool results</dt><dd className="code text-lg">{st.raw ?? 0}</dd></div>
              <div><dt className="text-xs text-muted">After merging</dt><dd className="code text-lg">{st.unique ?? 0}</dd></div>
              <div><dt className="text-xs text-muted">New</dt><dd className="code text-lg">{st.new ?? 0}</dd></div>
              <div><dt className="text-xs text-muted">Fixed since last scan</dt><dd className="code text-lg text-ok">{st.fixed ?? 0}</dd></div>
              <div><dt className="text-xs text-muted">Noise removed</dt><dd className="code text-lg">{Math.round((st.noise_reduction ?? 0) * 100)}%</dd></div>
              <div><dt className="text-xs text-muted">Components</dt><dd className="code text-lg">{st.components ?? "—"}</dd></div>
            </dl>
            <p className="mt-4 text-sm text-muted">Next: open the <Link to={`/app/projects/${s.project_id}?tab=fixes${isDemo ? "&org=demo" : ""}`}>Fix plan</Link> for
              package upgrades, then work through the <Link to={`/app/projects/${s.project_id}${q}`}>findings</Link> from P0 down.{" "}
              <Link to={`/app/guide${q}`}>Guide</Link></p>
          </Card>
          <Card title="Open by priority"><PriorityBars data={st.by_priority ?? {}} /></Card>
          <Card title="By type">
            <ul className="space-y-1.5 text-sm">
              {Object.entries(st.by_type ?? {}).map(([t, n]) => <li key={t} className="flex justify-between"><span>{TYPE_LABEL[t]}</span><span className="code">{n}</span></li>)}
              {!Object.keys(st.by_type ?? {}).length && <li className="text-muted">No open findings.</li>}
            </ul>
          </Card>
        </div>
      )}

      {s.scanner_runs.length > 0 && (
        <Card title="Engines">
          <ul className="divide-y divide-line text-sm">
            {s.scanner_runs.map((r) => (
              <li key={r.engine} className="flex flex-wrap items-center gap-3 py-2">
                {r.status === "ok" ? <CheckCircle2 className="h-4 w-4 text-ok" aria-hidden /> : <XCircle className="h-4 w-4 text-danger" aria-hidden />}
                <span className="code w-32">{r.engine}</span>
                {r.version && <span className="code text-muted">v{r.version}</span>}
                <span className="text-muted">{r.count ?? 0} results{r.duration_s !== undefined && ` · ${r.duration_s}s`}</span>
                {r.status !== "ok" && <Tag tone="danger">{r.status}</Tag>}
                {r.error && <p className="code w-full text-danger">{r.error.slice(0, 300)}</p>}
              </li>
            ))}
          </ul>
          {!s.is_complete && s.status === "done" && <p className="mt-3 text-xs text-muted">Because an engine didn't finish, nothing was auto-closed in this scan.</p>}
        </Card>
      )}
    </div>
  );
}
