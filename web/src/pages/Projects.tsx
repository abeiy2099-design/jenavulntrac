import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FolderPlus, Globe, Lock } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { api, type Priority, type Project } from "../api";
import { useSession } from "../auth";
import { Button, Empty, ErrorNote, Field, Input, Modal, PriorityChip, Select, Spinner, Tag, Textarea, timeAgo } from "../components/ui";

export function ProjectForm({ initial, onDone }: { initial?: Project; onDone: (p: Project) => void }) {
  const { org } = useSession();
  const [form, setForm] = useState({ name: initial?.name ?? "", description: initial?.description ?? "",
    internet_facing: initial?.internet_facing ?? true, criticality: initial?.criticality ?? "medium" });
  const save = useMutation({
    mutationFn: () => initial ? api<Project>(`/projects/${initial.id}`, { method: "PATCH", body: form })
      : api<Project>(`/orgs/${org!.id}/projects`, { body: form }),
    onSuccess: onDone,
  });
  const submit = (e: FormEvent) => { e.preventDefault(); save.mutate(); };
  return (
    <form onSubmit={submit} className="space-y-4">
      <Field label="Name">{(id) => <Input id={id} value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required maxLength={120} />}</Field>
      <Field label="Description (optional)">{(id) => <Textarea id={id} rows={2} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} maxLength={500} />}</Field>
      <fieldset className="space-y-2">
        <legend className="text-sm font-medium">Is it reachable from the internet?</legend>
        <p className="text-xs text-muted">This changes priorities: an exposed app gets shorter fix-by dates for the same issue.</p>
        <div className="grid grid-cols-2 gap-2">
          {[true, false].map((v) => (
            <label key={String(v)} className={`flex min-h-11 items-center gap-2 rounded-md border px-3 text-sm ${form.internet_facing === v ? "border-accent" : "border-line"}`}>
              <input type="radio" name="exposed" checked={form.internet_facing === v} onChange={() => setForm({ ...form, internet_facing: v })} />
              {v ? <><Globe className="h-4 w-4" aria-hidden />Internet-facing</> : <><Lock className="h-4 w-4" aria-hidden />Internal only</>}
            </label>
          ))}
        </div>
      </fieldset>
      <Field label="Business criticality">{(id) => (
        <Select id={id} value={form.criticality} onChange={(e) => setForm({ ...form, criticality: e.target.value })}>
          <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option>
        </Select>
      )}</Field>
      <ErrorNote error={save.error} />
      <Button variant="primary" busy={save.isPending}>{initial ? "Save changes" : "Create project"}</Button>
    </form>
  );
}

export default function Projects() {
  const { org, canWrite, isDemo } = useSession();
  const [params, setParams] = useSearchParams();
  const nav = useNavigate();
  const qc = useQueryClient();
  const open = params.get("new") === "1";
  const { data, isLoading } = useQuery({ queryKey: ["projects", org?.id], queryFn: () => api<Project[]>(`/orgs/${org!.id}/projects`), enabled: !!org });
  const q = isDemo ? "?org=demo" : "";
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">Projects</h1>
          <p className="text-sm text-muted">Each project is one app or service, with one or more things to scan.</p>
        </div>
        {canWrite && <Button variant="primary" onClick={() => setParams({ new: "1" })}><FolderPlus className="h-4 w-4" aria-hidden />New project</Button>}
      </div>
      {isLoading ? <Spinner /> : !data?.length ? <Empty title="No projects yet">{canWrite && "Create one to run your first scan."}</Empty> : (
        <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
          {data.map((p) => (
            <li key={p.id}>
              <Link to={`/app/projects/${p.id}${q}`} className="block h-full rounded-lg border border-line bg-surface p-4 text-ink no-underline transition-colors hover:border-muted">
                <div className="flex items-start justify-between gap-2">
                  <h2 className="font-medium">{p.name}</h2>
                  <Tag>{p.internet_facing ? "Internet-facing" : "Internal"}</Tag>
                </div>
                {p.description && <p className="mt-1 line-clamp-2 text-sm text-muted">{p.description}</p>}
                <div className="mt-3 flex flex-wrap items-center gap-1.5">
                  {(["P0", "P1", "P2", "P3", "P4"] as Priority[]).filter((k) => p.open_by_priority[k]).map((k) => (
                    <span key={k} className="flex items-center gap-1"><PriorityChip p={k} /><span className="code text-sm">{p.open_by_priority[k]}</span></span>
                  ))}
                  {!p.open_total && <span className="text-sm text-muted">No open findings</span>}
                </div>
                <p className="mt-3 text-xs text-muted">{p.last_scan ? `Last scan ${timeAgo(p.last_scan.created_at)} · ${p.last_scan.status}` : "Not scanned yet"}</p>
              </Link>
            </li>
          ))}
        </ul>
      )}
      <Modal open={open} onClose={() => setParams({})} title="New project">
        <ProjectForm onDone={(p) => { qc.invalidateQueries({ queryKey: ["projects"] }); nav(`/app/projects/${p.id}?tab=setup`); }} />
      </Modal>
    </div>
  );
}
