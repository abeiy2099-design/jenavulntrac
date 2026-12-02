import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Box, Download, FileUp, GitBranch, Globe, Play, Trash2, Upload } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { api, download, type Priority, type Project, type Scan, type Target } from "../api";
import { roleAtLeast, useSession } from "../auth";
import FindingsTable from "../components/FindingsTable";
import { Button, Card, Empty, ErrorNote, Field, Input, Modal, PriorityChip, Select, Spinner, Tabs, Tag, timeAgo } from "../components/ui";
import { ProjectForm } from "./Projects";

type Tab = "findings" | "fixes" | "scans" | "sbom" | "setup";

interface Upgrade { group_key: string; package: string; type: string; installed_version: string; count: number;
  priority: Priority; in_kev: boolean; upgrade_to: string; file: string }

function FixPlan({ projectId }: { projectId: string }) {
  const { data, isLoading } = useQuery({ queryKey: ["upgrades", projectId], queryFn: () => api<Upgrade[]>(`/projects/${projectId}/upgrades`) });
  if (isLoading) return <Spinner />;
  if (!data?.length) return <Empty title="No dependency upgrades needed" />;
  return (
    <div className="space-y-3">
      <p className="text-sm text-muted">One line per vulnerable package. Each upgrade fixes every listed issue for that package.</p>
      <div className="overflow-x-auto rounded-lg border border-line">
        <table className="w-full min-w-[620px] text-sm">
          <thead className="bg-surface text-left text-xs text-muted"><tr>
            <th className="px-3 py-2 font-medium">Priority</th><th className="px-3 py-2 font-medium">Package</th>
            <th className="px-3 py-2 font-medium">Upgrade</th><th className="px-3 py-2 font-medium">Fixes</th><th className="px-3 py-2 font-medium">Found in</th>
          </tr></thead>
          <tbody className="divide-y divide-line">
            {data.map((g) => (
              <tr key={g.group_key}>
                <td className="px-3 py-2"><PriorityChip p={g.priority} /></td>
                <td className="code px-3 py-2">{g.package}</td>
                <td className="code px-3 py-2">{g.installed_version} → <span className="text-ok">{g.upgrade_to || "no fix yet"}</span></td>
                <td className="px-3 py-2">{g.count} issue{g.count > 1 ? "s" : ""} {g.in_kev && <Tag tone="danger">KEV</Tag>}</td>
                <td className="code px-3 py-2 text-muted">{g.file}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Scans({ projectId }: { projectId: string }) {
  const { isDemo } = useSession();
  const { data, isLoading } = useQuery({ queryKey: ["scans", projectId], queryFn: () => api<Scan[]>(`/projects/${projectId}/scans`),
    refetchInterval: (q) => (q.state.data?.some((s) => ["queued", "running"].includes(s.status)) ? 3000 : false) });
  if (isLoading) return <Spinner />;
  if (!data?.length) return <Empty title="No scans yet" />;
  return (
    <ul className="divide-y divide-line rounded-lg border border-line">
      {data.map((s) => (
        <li key={s.id}>
          <Link to={`/app/scans/${s.id}${isDemo ? "?org=demo" : ""}`} className="flex min-h-12 flex-wrap items-center justify-between gap-2 px-4 py-2.5 text-ink no-underline hover:bg-surface">
            <span className="min-w-0">
              <span className="block truncate text-sm">{s.source_label || "scan"}</span>
              <span className="text-xs text-muted">{timeAgo(s.created_at)} · {s.trigger}{s.stats?.new !== undefined && ` · ${s.stats.new} new, ${s.stats.fixed ?? 0} fixed`}</span>
            </span>
            <Tag tone={s.status === "done" ? "ok" : s.status === "failed" ? "danger" : "accent"}>{s.status === "running" ? s.phase : s.status}</Tag>
          </Link>
        </li>
      ))}
    </ul>
  );
}

interface Component { name: string; version: string; purl: string; type: string; licenses: string[] }
function Sbom({ projectId }: { projectId: string }) {
  const [filter, setFilter] = useState("");
  const { data, isLoading } = useQuery({ queryKey: ["sbom", projectId], queryFn: () => api<{ scan_id: string | null; components: Component[] }>(`/projects/${projectId}/sbom`) });
  if (isLoading) return <Spinner />;
  if (!data?.scan_id) return <Empty title="No SBOM yet">A repo, upload or image scan produces a CycloneDX software bill of materials.</Empty>;
  const rows = data.components.filter((c) => !filter || `${c.name} ${c.purl}`.toLowerCase().includes(filter.toLowerCase()));
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input aria-label="Filter components" placeholder="Filter components" value={filter} onChange={(e) => setFilter(e.target.value)} className="max-w-xs" />
        <span className="text-sm text-muted">{data.components.length} components</span>
        <Button className="ml-auto" onClick={() => download(`/scans/${data.scan_id}/sbom`)}><Download className="h-4 w-4" aria-hidden />CycloneDX JSON</Button>
      </div>
      <div className="max-h-[560px] overflow-auto rounded-lg border border-line">
        <table className="w-full text-sm">
          <thead className="sticky top-0 bg-surface text-left text-xs text-muted"><tr>
            <th className="px-3 py-2 font-medium">Component</th><th className="px-3 py-2 font-medium">Version</th><th className="px-3 py-2 font-medium">License</th>
          </tr></thead>
          <tbody className="divide-y divide-line">
            {rows.slice(0, 1000).map((c) => (
              <tr key={c.purl || c.name + c.version}>
                <td className="code px-3 py-1.5">{c.name}</td><td className="code px-3 py-1.5 text-muted">{c.version}</td>
                <td className="px-3 py-1.5 text-muted">{c.licenses.join(", ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

const KIND_ICON = { repo: GitBranch, upload: FileUp, image: Box, website: Globe };

function AddTarget({ project }: { project: Project }) {
  const { me } = useSession();
  const nav = useNavigate();
  const [kind, setKind] = useState<"repo" | "image" | "website">("repo");
  const [ref, setRef] = useState("");
  const [branch, setBranch] = useState("");
  const [schedule, setSchedule] = useState("");
  const [history, setHistory] = useState(false);
  const save = useMutation({
    mutationFn: async () => {
      const t = await api<Target>(`/projects/${project.id}/targets`, { body: { kind, ref, branch, schedule, scan_history: history } });
      return api<Scan>(`/targets/${t.id}/scans`, { method: "POST" });
    },
    onSuccess: (s) => nav(`/app/scans/${s.id}`),
  });
  const ph = { repo: "https://github.com/owner/repo", image: "nginx:1.27 or ghcr.io/owner/app:tag", website: "https://app.example.com" };
  return (
    <form onSubmit={(e: FormEvent) => { e.preventDefault(); save.mutate(); }} className="space-y-4">
      <div className="grid grid-cols-3 gap-2" role="radiogroup" aria-label="What to scan">
        {(["repo", "image", "website"] as const).map((k) => {
          const Icon = KIND_ICON[k];
          return (
            <label key={k} className={`flex min-h-11 items-center justify-center gap-2 rounded-md border px-2 text-sm ${kind === k ? "border-accent" : "border-line"}`}>
              <input type="radio" className="sr-only" checked={kind === k} onChange={() => setKind(k)} />
              <Icon className="h-4 w-4" aria-hidden />{k === "repo" ? "Git repo" : k === "image" ? "Container" : "Website"}
            </label>
          );
        })}
      </div>
      <Field label={kind === "repo" ? "Public HTTPS clone URL" : kind === "image" ? "Image reference" : "Site URL"}
        hint={kind === "website" ? (me?.config?.dast ? "Passive scan only (no attacks). The domain must be verified in Settings → Domains." :
          "The website scanner isn't enabled on this instance.") : kind === "repo" ? "We clone a shallow copy, scan it without running any of its code, then delete it." : undefined}>
        {(id) => <Input id={id} value={ref} onChange={(e) => setRef(e.target.value)} placeholder={ph[kind]} required />}
      </Field>
      {kind === "repo" && (
        <>
          <Field label="Branch (optional)">{(id) => <Input id={id} value={branch} onChange={(e) => setBranch(e.target.value)} placeholder="default branch" />}</Field>
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={history} onChange={(e) => setHistory(e.target.checked)} />
            Also search git history for leaked secrets (slower)</label>
        </>
      )}
      <Field label="Re-scan automatically">{(id) => (
        <Select id={id} value={schedule} onChange={(e) => setSchedule(e.target.value)}>
          <option value="">Only when I ask</option><option value="daily">Daily</option><option value="weekly">Weekly</option>
        </Select>
      )}</Field>
      <ErrorNote error={save.error} />
      <Button variant="primary" busy={save.isPending}><Play className="h-4 w-4" aria-hidden />Add and scan now</Button>
    </form>
  );
}

function Setup({ project }: { project: Project }) {
  const { org, canWrite } = useSession();
  const qc = useQueryClient();
  const nav = useNavigate();
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);
  const importRef = useRef<HTMLInputElement>(null);
  const [importFmt, setImportFmt] = useState("sarif");
  const refresh = () => qc.invalidateQueries();
  const scan = useMutation({ mutationFn: (id: string) => api<Scan>(`/targets/${id}/scans`, { method: "POST" }),
    onSuccess: (s) => nav(`/app/scans/${s.id}`) });
  const remove = useMutation({ mutationFn: (id: string) => api(`/targets/${id}`, { method: "DELETE" }), onSuccess: refresh });
  const upload = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("file", file); return api<Scan>(`/projects/${project.id}/upload`, { form: fd }); },
    onSuccess: (s) => nav(`/app/scans/${s.id}`),
  });
  const imp = useMutation({
    mutationFn: (file: File) => { const fd = new FormData(); fd.append("file", file); fd.append("format", importFmt); return api<Scan>(`/projects/${project.id}/imports`, { form: fd }); },
    onSuccess: (s) => nav(`/app/scans/${s.id}`),
  });
  const delProject = useMutation({ mutationFn: () => api(`/projects/${project.id}`, { method: "DELETE" }), onSuccess: () => { refresh(); nav("/app/projects"); } });
  const [rule, setRule] = useState({ path_glob: "", rule_id: "", package: "", vuln_id: "", reason: "" });
  const rules = useQuery({ queryKey: ["rules", project.id], queryFn: () => api<(typeof rule & { id: string; project_id: string | null })[]>(`/projects/${project.id}/ignore-rules`) });
  const addRule = useMutation({ mutationFn: () => api(`/projects/${project.id}/ignore-rules`, { body: rule }),
    onSuccess: () => { setRule({ path_glob: "", rule_id: "", package: "", vuln_id: "", reason: "" }); refresh(); } });
  const delRule = useMutation({ mutationFn: (id: string) => api(`/ignore-rules/${id}`, { method: "DELETE" }), onSuccess: refresh });

  return (
    <div className="space-y-5">
      <Card title="What gets scanned" actions={canWrite && <Button variant="primary" onClick={() => setAdding(true)}>Add source</Button>}>
        {!project.targets?.length ? <p className="text-sm text-muted">Nothing yet. Add a repo, image or website, or upload a zip below.</p> : (
          <ul className="divide-y divide-line">
            {project.targets.map((t) => {
              const Icon = KIND_ICON[t.kind];
              return (
                <li key={t.id} className="flex flex-wrap items-center gap-3 py-2.5">
                  <Icon className="h-4 w-4 text-muted" aria-hidden />
                  <span className="code min-w-0 flex-1 truncate">{t.ref}{t.branch && ` @ ${t.branch}`}</span>
                  {t.schedule && <Tag>{t.schedule}</Tag>}
                  {canWrite && <>
                    <Button onClick={() => scan.mutate(t.id)} busy={scan.isPending && scan.variables === t.id}><Play className="h-4 w-4" aria-hidden />Scan</Button>
                    <button aria-label={`Remove ${t.ref}`} onClick={() => remove.mutate(t.id)} className="flex h-10 w-10 items-center justify-center rounded-md text-muted hover:bg-surface-2 hover:text-danger">
                      <Trash2 className="h-4 w-4" aria-hidden /></button>
                  </>}
                </li>
              );
            })}
          </ul>
        )}
        <ErrorNote error={scan.error} />
      </Card>

      {canWrite && (
        <div className="grid gap-5 lg:grid-cols-2">
          <Card title="Upload source code">
            <p className="mb-3 text-sm text-muted">A .zip of your project (up to 200 MB). For private code you don't want to connect.
              Leave out <span className="code">node_modules</span>, build folders and <span className="code">.env</span> files. <Link to="/app/guide#zip">How to zip it</Link></p>
            <input ref={fileRef} type="file" accept=".zip" className="hidden" onChange={(e) => e.target.files?.[0] && upload.mutate(e.target.files[0])} />
            <Button onClick={() => fileRef.current?.click()} busy={upload.isPending}><Upload className="h-4 w-4" aria-hidden />Choose zip and scan</Button>
            <div className="mt-2"><ErrorNote error={upload.error} /></div>
          </Card>
          <Card title="Import results from another tool">
            <p className="mb-3 text-sm text-muted">SARIF (CodeQL, Semgrep, Snyk…), CycloneDX with vulnerabilities, or raw Trivy, OSV-Scanner, Gitleaks, Opengrep or ZAP JSON.</p>
            <div className="flex flex-wrap gap-2">
              <Select aria-label="Format" value={importFmt} onChange={(e) => setImportFmt(e.target.value)} className="w-auto">
                {["sarif", "cyclonedx", "trivy", "osv", "gitleaks", "opengrep", "zap"].map((f) => <option key={f} value={f}>{f}</option>)}
              </Select>
              <input ref={importRef} type="file" accept=".json,.sarif" className="hidden" onChange={(e) => e.target.files?.[0] && imp.mutate(e.target.files[0])} />
              <Button onClick={() => importRef.current?.click()} busy={imp.isPending}><FileUp className="h-4 w-4" aria-hidden />Choose file</Button>
            </div>
            <div className="mt-2"><ErrorNote error={imp.error} /></div>
          </Card>
        </div>
      )}

      <Card title="Scan from CI">
        <p className="mb-2 text-sm text-muted">Create an API token in Settings, then add this step. It fails the build on P0/P1 findings or leaked secrets.</p>
        <pre className="code overflow-x-auto rounded-md border border-line bg-bg p-3 whitespace-pre">{`- name: JenaVulnTrac
  run: |
    docker run --rm -v "$PWD:/src" -e JVT_URL -e JVT_TOKEN \\
      ghcr.io/abeiy2099-design/jenavulntrac:1.0.0 \\
      jvt scan /src --project ${project.id} --fail-on p0,p1,secret
  env:
    JVT_URL: ${window.location.origin}
    JVT_TOKEN: \${{ secrets.JVT_TOKEN }}`}</pre>
      </Card>

      <Card title="Ignore rules">
        <p className="mb-3 text-sm text-muted">Hide findings you've decided don't apply (test fixtures, vendored code). Matches are kept as "Ignored", never deleted.
          You can also commit a <span className="code">.jvtignore</span> file with lines like <span className="code">path:tests/**</span>.</p>
        <ul className="mb-3 divide-y divide-line text-sm">
          {rules.data?.map((r) => (
            <li key={r.id} className="flex items-center gap-2 py-2">
              <span className="code flex-1">{[r.path_glob && `path:${r.path_glob}`, r.rule_id && `rule:${r.rule_id}`, r.package && `package:${r.package}`, r.vuln_id && `vuln:${r.vuln_id}`].filter(Boolean).join(" ")}</span>
              <span className="text-muted">{r.reason}{!r.project_id && " (org-wide)"}</span>
              {canWrite && <button aria-label="Delete rule" onClick={() => delRule.mutate(r.id)} className="flex h-10 w-10 items-center justify-center rounded-md text-muted hover:text-danger"><Trash2 className="h-4 w-4" aria-hidden /></button>}
            </li>
          ))}
          {!rules.data?.length && <li className="py-2 text-muted">No rules.</li>}
        </ul>
        {canWrite && (
          <form onSubmit={(e) => { e.preventDefault(); addRule.mutate(); }} className="grid gap-2 sm:grid-cols-2">
            <Input aria-label="Path glob" placeholder="Path glob, e.g. tests/**" value={rule.path_glob} onChange={(e) => setRule({ ...rule, path_glob: e.target.value })} />
            <Input aria-label="Rule id" placeholder="Rule id" value={rule.rule_id} onChange={(e) => setRule({ ...rule, rule_id: e.target.value })} />
            <Input aria-label="Package" placeholder="Package name" value={rule.package} onChange={(e) => setRule({ ...rule, package: e.target.value })} />
            <Input aria-label="Vulnerability id" placeholder="CVE or GHSA id" value={rule.vuln_id} onChange={(e) => setRule({ ...rule, vuln_id: e.target.value })} />
            <Input aria-label="Reason" placeholder="Reason (required)" value={rule.reason} onChange={(e) => setRule({ ...rule, reason: e.target.value })} required minLength={3} className="sm:col-span-2" />
            <div className="sm:col-span-2"><ErrorNote error={addRule.error} /></div>
            <Button busy={addRule.isPending} className="sm:w-fit">Add rule</Button>
          </form>
        )}
      </Card>

      {canWrite && (
        <Card title="Project settings" actions={<Button onClick={() => setEditing(true)}>Edit</Button>}>
          <p className="text-sm text-muted">{project.internet_facing ? "Internet-facing" : "Internal only"} · criticality {project.criticality}</p>
          {roleAtLeast(org?.role, "admin") && (
            <Button variant="danger" className="mt-4" busy={delProject.isPending}
              onClick={() => window.confirm(`Delete ${project.name} and all its findings? This can't be undone.`) && delProject.mutate()}>
              <Trash2 className="h-4 w-4" aria-hidden />Delete project</Button>
          )}
        </Card>
      )}
      <Modal open={adding} onClose={() => setAdding(false)} title="Add something to scan">
        <AddTarget project={project} />
      </Modal>
      <Modal open={editing} onClose={() => setEditing(false)} title="Edit project">
        <ProjectForm initial={project} onDone={() => { setEditing(false); refresh(); }} />
      </Modal>
    </div>
  );
}

export default function ProjectPage() {
  const { id } = useParams();
  const [params, setParams] = useSearchParams();
  const { isDemo } = useSession();
  const tab = (params.get("tab") as Tab) || "findings";
  const { data: p, isLoading, error } = useQuery({ queryKey: ["project", id], queryFn: () => api<Project>(`/projects/${id}`) });
  if (isLoading) return <Spinner />;
  if (error || !p) return <ErrorNote error={error ?? new Error("Not found")} />;
  const setTab = (t: Tab) => {
    const next = new URLSearchParams(isDemo ? { org: "demo" } : {});
    if (t !== "findings") next.set("tab", t);
    setParams(next);
  };
  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{p.name}</h1>
          <p className="text-sm text-muted">{p.description || (p.internet_facing ? "Internet-facing" : "Internal")}</p>
        </div>
        <div className="flex flex-wrap gap-2">
          {(["csv", "sarif", "vex"] as const).map((f) => (
            <Button key={f} variant="ghost" onClick={() => download(`/projects/${p.id}/export?format=${f}`)}><Download className="h-4 w-4" aria-hidden />{f.toUpperCase()}</Button>
          ))}
        </div>
      </div>
      <Tabs<Tab> value={tab} onChange={setTab} tabs={[
        { id: "findings", label: "Findings", count: p.open_total }, { id: "fixes", label: "Fix plan" },
        { id: "scans", label: "Scans" }, { id: "sbom", label: "Components" }, { id: "setup", label: "Setup" },
      ]} />
      {tab === "findings" && <FindingsTable scope={{ kind: "project", id: p.id }} />}
      {tab === "fixes" && <FixPlan projectId={p.id} />}
      {tab === "scans" && <Scans projectId={p.id} />}
      {tab === "sbom" && <Sbom projectId={p.id} />}
      {tab === "setup" && <Setup project={p} />}
    </div>
  );
}
