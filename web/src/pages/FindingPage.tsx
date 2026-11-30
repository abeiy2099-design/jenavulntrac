import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeft, Bot, Flame, Sparkles } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useParams } from "react-router-dom";
import { api, ApiError, type AiResult, type FindingDetail } from "../api";
import { useSession } from "../auth";
import { Button, Card, ErrorNote, Field, Input, PriorityChip, Select, Spinner, STATE_LABEL, TYPE_LABEL, Tag, Textarea,
  dueLabel, locationText, timeAgo } from "../components/ui";

export function TriageForm({ onSubmit, busy, error, current }: {
  onSubmit: (b: Record<string, unknown>) => void; busy: boolean; error: unknown; current?: string;
}) {
  const [state, setState] = useState(current && !["open", "ignored"].includes(current) ? current : "confirmed");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState(() => new Date(Date.now() + 90 * 86400000).toISOString().slice(0, 10));
  const submit = (e: FormEvent) => {
    e.preventDefault();
    onSubmit({ state, reason, risk_accepted_until: state === "accepted" ? new Date(until + "T23:59:00").toISOString() : null });
  };
  return (
    <form onSubmit={submit} className="space-y-3">
      <Field label="New state">{(id) => (
        <Select id={id} value={state} onChange={(e) => setState(e.target.value)}>
          <option value="open">Open</option><option value="confirmed">Confirmed (real, needs a fix)</option>
          <option value="false_positive">False positive</option><option value="accepted">Accept the risk (with expiry)</option>
          <option value="fixed">Mark fixed</option>
        </Select>
      )}</Field>
      {state === "accepted" && (
        <Field label="Accepted until" hint="Max 1 year. It re-opens automatically on this date.">
          {(id) => <Input id={id} type="date" value={until} onChange={(e) => setUntil(e.target.value)} required
            min={new Date(Date.now() + 86400000).toISOString().slice(0, 10)} max={new Date(Date.now() + 365 * 86400000).toISOString().slice(0, 10)} />}
        </Field>
      )}
      <Field label="Reason" hint="Goes into the audit trail. A ticket link or one sentence is enough.">
        {(id) => <Textarea id={id} rows={2} value={reason} onChange={(e) => setReason(e.target.value)} required minLength={3} />}
      </Field>
      <ErrorNote error={error} />
      <Button variant="primary" busy={busy}>Save</Button>
    </form>
  );
}

const AI_LABEL = { explain: "Explain it", fix: "Suggest a fix", triage: "Is it real?" } as const;
// fixed display order (stored JSON doesn't keep key order)
const AI_FIELDS = { explain: ["summary", "impact", "exploitability"], fix: ["approach", "diff", "verify"],
  triage: ["verdict", "confidence", "reasoning"] } as const;
const VERDICT: Record<string, string> = { likely_real: "Likely real", likely_false_positive: "Likely a false positive", needs_review: "Needs a human look" };

function AiPanel({ f, canWrite, isDemo }: { f: FindingDetail; canWrite: boolean; isDemo: boolean }) {
  const qc = useQueryClient();
  const [err, setErr] = useState<unknown>(null);
  const run = useMutation({
    mutationFn: (task: keyof typeof AI_LABEL) => api<AiResult>(`/findings/${f.id}/ai/${task}`, { method: "POST" }),
    onSuccess: () => { setErr(null); qc.invalidateQueries({ queryKey: ["finding", f.id] }); },
    onError: setErr,
  });
  const results = (Object.keys(AI_LABEL) as (keyof typeof AI_LABEL)[]).filter((k) => f.ai?.[k]);
  return (
    <Card title={<h2 className="flex items-center gap-2 text-sm font-semibold"><Bot className="h-4 w-4 text-accent-ink" aria-hidden />AI assistant</h2>}>
      {(canWrite || isDemo) && (
        <div className="flex flex-wrap gap-2">
          {(Object.keys(AI_LABEL) as (keyof typeof AI_LABEL)[]).map((k) => (
            <Button key={k} onClick={() => run.mutate(k)} busy={run.isPending && run.variables === k}
              disabled={isDemo && !f.ai?.[k]}><Sparkles className="h-3.5 w-3.5" aria-hidden />{AI_LABEL[k]}</Button>
          ))}
        </div>
      )}
      {err instanceof ApiError && err.status === 409 ? (
        <p className="mt-3 text-sm text-muted">Connect your own Claude key or a local Ollama model in <Link to="/app/settings?tab=ai">Settings → AI</Link>.
          It's optional; everything else works without it.</p>
      ) : <div className="mt-3"><ErrorNote error={err} /></div>}
      {results.map((k) => {
        const r = f.ai[k]!;
        return (
          <div key={k} className="mt-4 space-y-2 border-t border-line pt-3 text-sm">
            <p className="text-xs font-medium tracking-wide text-muted uppercase">{AI_LABEL[k]}</p>
            {AI_FIELDS[k].map((key) => {
              const val = r[key];
              if (!val) return null;
              return key === "diff" ? <pre key={key} className="code overflow-x-auto rounded-md bg-bg p-3 whitespace-pre">{val}</pre> : (
                <p key={key}><span className="text-muted capitalize">{key}: </span>{key === "verdict" ? VERDICT[val] ?? val : val}</p>
              );
            })}
            <p className="text-xs text-muted">{r.model ? `Generated by ${r.model}` : "Pre-generated for the demo"}{r.generated_at && ` · ${timeAgo(r.generated_at)}`}. AI can be wrong: check before you change code.</p>
          </div>
        );
      })}
      {!results.length && !canWrite && !isDemo && <p className="text-sm text-muted">Members can ask the AI assistant about this finding.</p>}
    </Card>
  );
}

export default function FindingPage() {
  const { id } = useParams();
  const { canWrite, isDemo } = useSession();
  const qc = useQueryClient();
  const [comment, setComment] = useState("");
  const { data: f, isLoading, error } = useQuery({ queryKey: ["finding", id], queryFn: () => api<FindingDetail>(`/findings/${id}`) });
  const triage = useMutation({
    mutationFn: (b: Record<string, unknown>) => api(`/findings/${id}`, { method: "PATCH", body: b }),
    onSuccess: () => qc.invalidateQueries(),
  });
  const addComment = useMutation({
    mutationFn: () => api(`/findings/${id}/comments`, { body: { body: comment } }),
    onSuccess: () => { setComment(""); qc.invalidateQueries({ queryKey: ["finding", id] }); },
  });
  if (isLoading) return <Spinner />;
  if (error || !f) return <ErrorNote error={error ?? new Error("Not found")} />;
  const due = dueLabel(f.due_at);
  const q = isDemo ? "?org=demo" : "";

  return (
    <div className="space-y-5">
      {f.project && <Link to={`/app/projects/${f.project.id}${q}`} className="inline-flex items-center gap-1 text-sm text-muted no-underline hover:text-ink">
        <ArrowLeft className="h-4 w-4" aria-hidden />{f.project.name}</Link>}
      <header className="space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <PriorityChip p={f.priority} long />
          <Tag>{TYPE_LABEL[f.type]}</Tag>
          <Tag tone={f.state === "fixed" ? "ok" : "muted"}>{STATE_LABEL[f.state]}</Tag>
          {f.in_kev && <Tag tone="danger"><Flame className="h-3 w-3" aria-hidden />Exploited in the wild (CISA KEV)</Tag>}
        </div>
        <h1 className="text-xl font-semibold tracking-tight">{f.title}</h1>
        <p className="text-sm text-muted">{f.priority_reason}</p>
      </header>

      <div className="grid gap-5 lg:grid-cols-[1fr_340px]">
        <div className="min-w-0 space-y-5">
          <Card title="Where">
            <dl className="grid grid-cols-[120px_1fr] gap-x-4 gap-y-2 text-sm">
              {f.package && <><dt className="text-muted">Package</dt><dd className="code">{f.package}@{f.installed_version}</dd></>}
              {f.fixed_version && <><dt className="text-muted">Fixed in</dt><dd className="code">{f.fixed_version}</dd></>}
              <dt className="text-muted">Location</dt><dd className="code break-all">{locationText(f.location) || "—"}</dd>
              {f.location.resource && <><dt className="text-muted">Resource</dt><dd className="code">{f.location.resource}</dd></>}
              {f.location.param && <><dt className="text-muted">Parameter</dt><dd className="code">{f.location.method} {f.location.param}</dd></>}
              <dt className="text-muted">Rule / ID</dt><dd className="code break-all">{f.rule_id}</dd>
              {f.vuln_ids.length > 1 && <><dt className="text-muted">Aliases</dt><dd className="code break-all">{f.vuln_ids.join(", ")}</dd></>}
              <dt className="text-muted">Found by</dt><dd>{f.sources.join(", ")}</dd>
              {f.evidence.also_matched?.length ? <><dt className="text-muted">Also matched</dt><dd className="code break-all text-muted">{f.evidence.also_matched.join(", ")}</dd></> : null}
            </dl>
            {f.evidence.snippet && <pre className="code mt-4 overflow-x-auto rounded-md border border-line bg-bg p-3 whitespace-pre">{f.evidence.snippet}</pre>}
          </Card>
          {f.description && <Card title="What it is"><p className="text-sm whitespace-pre-line text-muted">{f.description.slice(0, 4000).replace(/^#{1,6}\s*/gm, "")}</p></Card>}
          {f.remediation && <Card title="How to fix"><p className="text-sm whitespace-pre-line">{f.remediation}</p></Card>}
          <AiPanel f={f} canWrite={canWrite} isDemo={isDemo} />
          <Card title="History">
            <ol className="space-y-3 text-sm">
              <li className="text-muted">First seen {timeAgo(f.first_seen_at)} · last seen {timeAgo(f.last_seen_at)}</li>
              {f.events.map((e) => (
                <li key={e.id} className="border-l-2 border-line pl-3">
                  <p><span className="font-medium">{e.actor}</span>{" "}
                    <span className="text-muted">{e.kind === "comment" ? "commented" : e.kind === "assign" ? e.body.toLowerCase() :
                      `${STATE_LABEL[e.from] ?? e.from} → ${STATE_LABEL[e.to] ?? e.to}`} · {timeAgo(e.created_at)}</span></p>
                  {e.kind !== "assign" && e.body && <p className="text-muted">{e.body}</p>}
                </li>
              ))}
            </ol>
            {canWrite && (
              <form className="mt-4 flex gap-2" onSubmit={(e) => { e.preventDefault(); if (comment.trim()) addComment.mutate(); }}>
                <Input aria-label="Add a comment" placeholder="Add a comment" value={comment} onChange={(e) => setComment(e.target.value)} />
                <Button busy={addComment.isPending}>Comment</Button>
              </form>
            )}
          </Card>
        </div>

        <aside className="space-y-5">
          <Card title="Risk">
            <dl className="grid grid-cols-2 gap-3 text-sm">
              <div><dt className="text-xs text-muted">Fix by</dt><dd className={`code ${due.overdue && f.state !== "fixed" ? "text-danger" : ""}`}>{f.state === "fixed" ? "Fixed" : due.text}</dd></div>
              <div><dt className="text-xs text-muted">Severity</dt><dd className="capitalize">{f.severity}</dd></div>
              <div><dt className="text-xs text-muted">CVSS</dt><dd className="code">{f.cvss_score ?? "—"}</dd></div>
              <div><dt className="text-xs text-muted">EPSS (30-day)</dt><dd className="code">{f.epss !== null ? `${(f.epss * 100).toFixed(1)}%` : "—"}</dd></div>
              <div><dt className="text-xs text-muted">CISA KEV</dt><dd>{f.in_kev ? "Yes" : "No"}</dd></div>
              <div><dt className="text-xs text-muted">Exposure</dt><dd>{f.project?.internet_facing ? "Internet-facing" : "Internal"}</dd></div>
            </dl>
            {f.cwe.length > 0 && <p className="mt-3 text-xs text-muted">Weakness: {f.cwe.map((c) => (
              <a key={c} href={`https://cwe.mitre.org/data/definitions/${c.replace("CWE-", "")}.html`} target="_blank" rel="noopener noreferrer nofollow" className="mr-2">{c}</a>
            ))}</p>}
          </Card>
          {canWrite && (
            <Card title="Triage">
              {f.state === "accepted" && f.risk_accepted_until && <p className="mb-3 text-sm text-muted">Accepted until {new Date(f.risk_accepted_until).toLocaleDateString()}.</p>}
              <TriageForm key={f.state} current={f.state} onSubmit={(b) => triage.mutate(b)} busy={triage.isPending} error={triage.error} />
            </Card>
          )}
          {f.references.length > 0 && (
            <Card title="References">
              <ul className="space-y-1.5 text-sm">
                {f.references.filter((r) => r.startsWith("https://") || r.startsWith("http://")).slice(0, 8).map((r) => (
                  <li key={r} className="min-w-0"><a href={r} target="_blank" rel="noopener noreferrer nofollow" className="block truncate">
                    {r.replace(/^https?:\/\//, "").slice(0, 60)}</a></li>
                ))}
              </ul>
            </Card>
          )}
        </aside>
      </div>
    </div>
  );
}
