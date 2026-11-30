import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Flame, Search } from "lucide-react";
import { useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { api, type Finding, type Page } from "../api";
import { useSession } from "../auth";
import { TriageForm } from "../pages/FindingPage";
import { Button, Empty, Input, Modal, PriorityChip, Select, Spinner, STATE_LABEL, TYPE_LABEL, Tag, cx, dueLabel, locationText } from "./ui";

const PAGE = 50;

export default function FindingsTable({ scope }: { scope: { kind: "org" | "project"; id: string } }) {
  const { canWrite, isDemo } = useSession();
  const [params, setParams] = useSearchParams();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [bulkOpen, setBulkOpen] = useState(false);
  const qc = useQueryClient();
  const f = {
    state: params.get("state") ?? "open", priority: params.get("priority") ?? "", type: params.get("type") ?? "",
    q: params.get("q") ?? "", kev: params.get("kev") ?? "", sort: params.get("sort") ?? "priority",
    offset: Number(params.get("offset") ?? 0),
  };
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    if (k !== "offset") next.delete("offset");
    setParams(next, { replace: true });
    setSelected(new Set());
  };
  const qs = useMemo(() => {
    const p = new URLSearchParams({ state: f.state, sort: f.sort, offset: String(f.offset), limit: String(PAGE) });
    if (f.priority) p.set("priority", f.priority);
    if (f.type) p.set("type", f.type);
    if (f.q) p.set("q", f.q);
    if (f.kev) p.set("kev", "true");
    return p.toString();
  }, [f.state, f.sort, f.offset, f.priority, f.type, f.q, f.kev]);
  const base = scope.kind === "org" ? `/orgs/${scope.id}/findings` : `/projects/${scope.id}/findings`;
  const { data, isLoading, error } = useQuery({ queryKey: ["findings", base, qs], queryFn: () => api<Page<Finding>>(`${base}?${qs}`),
    placeholderData: (prev) => prev });
  const [search, setSearch] = useState(f.q);
  const demoQ = isDemo ? "?org=demo" : "";

  const toggle = (id: string) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id);
    else n.add(id);
    return n;
  });
  const bulk = useMutation({
    mutationFn: (body: Record<string, unknown>) => api("/findings/bulk", { body: { ...body, ids: [...selected] } }),
    onSuccess: () => {
      setSelected(new Set());
      setBulkOpen(false);
      qc.invalidateQueries();
    },
  });

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <form className="relative min-w-[220px] flex-1" onSubmit={(e) => { e.preventDefault(); set("q", search.trim()); }}>
          <Search className="pointer-events-none absolute top-1/2 left-3 h-4 w-4 -translate-y-1/2 text-muted" aria-hidden />
          <Input aria-label="Search findings" placeholder="Search title, CVE, package, file…" value={search}
            onChange={(e) => setSearch(e.target.value)} className="pl-9" />
        </form>
        <Select aria-label="State" value={f.state} onChange={(e) => set("state", e.target.value)} className="w-auto">
          <option value="open">Open</option><option value="confirmed">Confirmed</option><option value="accepted">Accepted risk</option>
          <option value="false_positive">False positive</option><option value="fixed">Fixed</option><option value="ignored">Ignored</option>
          <option value="all">All states</option>
        </Select>
        <Select aria-label="Priority" value={f.priority} onChange={(e) => set("priority", e.target.value)} className="w-auto">
          <option value="">Any priority</option><option value="P0,P1">P0 + P1</option>
          {["P0", "P1", "P2", "P3", "P4"].map((p) => <option key={p} value={p}>{p}</option>)}
        </Select>
        <Select aria-label="Type" value={f.type} onChange={(e) => set("type", e.target.value)} className="w-auto">
          <option value="">Any type</option>
          {Object.entries(TYPE_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </Select>
        <Select aria-label="Sort" value={f.sort} onChange={(e) => set("sort", e.target.value)} className="w-auto">
          <option value="priority">Sort: priority</option><option value="due">Sort: fix-by date</option>
          <option value="epss">Sort: EPSS</option><option value="recent">Sort: newest</option>
        </Select>
        <label className="flex min-h-10 items-center gap-2 rounded-md border border-line px-3 text-sm">
          <input type="checkbox" checked={!!f.kev} onChange={(e) => set("kev", e.target.checked ? "1" : "")} />In KEV
        </label>
      </div>

      {canWrite && selected.size > 0 && (
        <div className="flex items-center gap-3 rounded-md border border-line bg-surface-2 px-3 py-2 text-sm">
          <span>{selected.size} selected</span>
          <Button onClick={() => setBulkOpen(true)}>Triage selected</Button>
          <Button variant="ghost" onClick={() => setSelected(new Set())}>Clear</Button>
        </div>
      )}

      {isLoading ? <Spinner /> : error ? <p className="text-danger">{(error as Error).message}</p> : !data?.items.length ? (
        <Empty title={f.state === "open" && !f.q && !f.priority && !f.type ? "No open findings" : "Nothing matches these filters"}>
          {f.state === "open" ? "Run a scan, or change the filters." : "Try clearing a filter."}
        </Empty>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-line">
          <table className="w-full min-w-[760px] text-sm">
            <thead className="bg-surface text-left text-xs text-muted">
              <tr>
                {canWrite && <th className="w-10 px-3 py-2"><span className="sr-only">Select</span>
                  <input type="checkbox" aria-label="Select all on this page" checked={data.items.every((i) => selected.has(i.id))}
                    onChange={(e) => setSelected(e.target.checked ? new Set(data.items.map((i) => i.id)) : new Set())} /></th>}
                <th className="px-3 py-2 font-medium">Priority</th>
                <th className="px-3 py-2 font-medium">Finding</th>
                <th className="px-3 py-2 font-medium">Type</th>
                <th className="px-3 py-2 font-medium">Exploit signals</th>
                <th className="px-3 py-2 font-medium">Fix by</th>
                <th className="px-3 py-2 font-medium">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line bg-bg">
              {data.items.map((i) => {
                const due = dueLabel(i.due_at);
                return (
                  <tr key={i.id} className="hover:bg-surface">
                    {canWrite && <td className="px-3 py-2"><input type="checkbox" aria-label={`Select ${i.title}`} checked={selected.has(i.id)} onChange={() => toggle(i.id)} /></td>}
                    <td className="px-3 py-2"><PriorityChip p={i.priority} /></td>
                    <td className="max-w-[420px] px-3 py-2">
                      <Link to={`/app/findings/${i.id}${demoQ}`} className="block truncate font-medium text-ink no-underline hover:text-accent-ink">{i.title}</Link>
                      <span className="code block truncate text-muted">
                        {i.package ? `${i.package}@${i.installed_version}` : locationText(i.location)}
                        {i.vuln_ids[0] && ` · ${i.rule_id}`}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-muted">{TYPE_LABEL[i.type]}</td>
                    <td className="px-3 py-2">
                      <span className="flex flex-wrap gap-1">
                        {i.in_kev && <Tag tone="danger"><Flame className="h-3 w-3" aria-hidden />KEV</Tag>}
                        {i.epss !== null && i.epss >= 0.01 && <Tag>EPSS {Math.round(i.epss * 100)}%</Tag>}
                        {i.sources.length > 1 && <Tag>{i.sources.length} tools</Tag>}
                        {!i.in_kev && (i.epss ?? 0) < 0.01 && i.sources.length < 2 && <span className="text-muted">—</span>}
                      </span>
                    </td>
                    <td className={cx("code px-3 py-2 whitespace-nowrap", due.overdue && i.state !== "fixed" ? "text-danger" : "text-muted")}>
                      {i.state === "fixed" ? "—" : due.text}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap text-muted">{STATE_LABEL[i.state]}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {data && data.total > PAGE && (
        <div className="flex items-center justify-between text-sm text-muted">
          <span>{f.offset + 1}–{Math.min(f.offset + PAGE, data.total)} of {data.total}</span>
          <div className="flex gap-2">
            <Button disabled={f.offset === 0} onClick={() => set("offset", String(Math.max(0, f.offset - PAGE)))}>Previous</Button>
            <Button disabled={f.offset + PAGE >= data.total} onClick={() => set("offset", String(f.offset + PAGE))}>Next</Button>
          </div>
        </div>
      )}

      <Modal open={bulkOpen} onClose={() => setBulkOpen(false)} title={`Triage ${selected.size} findings`}>
        <TriageForm onSubmit={(b) => bulk.mutate(b)} busy={bulk.isPending} error={bulk.error} />
      </Modal>
    </div>
  );
}
