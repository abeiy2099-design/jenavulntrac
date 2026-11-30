import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Download, Trash2 } from "lucide-react";
import QRCode from "qrcode";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router-dom";
import { api, download, type Role } from "../api";
import { roleAtLeast, useSession } from "../auth";
import { Button, Card, ErrorNote, Field, Input, Select, Spinner, Tabs, Tag, timeAgo } from "../components/ui";

type Tab = "account" | "members" | "tokens" | "ai" | "sla" | "notifications" | "domains" | "audit";

function Row({ children }: { children: ReactNode }) {
  return <li className="flex flex-wrap items-center gap-3 py-2.5 text-sm">{children}</li>;
}

function Account() {
  const { me } = useSession();
  const qc = useQueryClient();
  const nav = useNavigate();
  const u = me!.user!;
  const [name, setName] = useState(u.name);
  const [pw, setPw] = useState({ current_password: "", new_password: "" });
  const [setup, setSetup] = useState<{ secret: string; uri: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [del, setDel] = useState({ password: "", confirm: "" });
  const done = () => qc.invalidateQueries({ queryKey: ["me"] });

  const saveName = useMutation({ mutationFn: () => api("/me", { method: "PATCH", body: { name } }), onSuccess: done });
  const changePw = useMutation({ mutationFn: () => api("/auth/password/change", { body: pw }), onSuccess: () => setPw({ current_password: "", new_password: "" }) });
  const startTotp = useMutation({
    mutationFn: () => api<{ secret: string; uri: string }>("/auth/totp/setup", { method: "POST" }),
    onSuccess: async (r) => setSetup({ ...r, qr: await QRCode.toDataURL(r.uri, { margin: 1, width: 180 }) }),
  });
  const enable = useMutation({ mutationFn: () => api<{ recovery_codes: string[] }>("/auth/totp/enable", { body: { code } }),
    onSuccess: (r) => { setCodes(r.recovery_codes); setSetup(null); setCode(""); done(); } });
  const disable = useMutation({ mutationFn: () => api("/auth/totp/disable", { body: { code } }), onSuccess: () => { setCode(""); done(); } });
  const resend = useMutation({ mutationFn: () => api("/auth/resend-verification", { method: "POST" }) });
  const delAcct = useMutation({ mutationFn: () => api("/me", { method: "DELETE", body: del }), onSuccess: () => { qc.clear(); nav("/"); } });

  return (
    <div className="grid gap-5 lg:grid-cols-2">
      <Card title="Profile">
        <form onSubmit={(e) => { e.preventDefault(); saveName.mutate(); }} className="space-y-3">
          <Field label="Name">{(id) => <Input id={id} value={name} onChange={(e) => setName(e.target.value)} required />}</Field>
          <p className="text-sm text-muted">{u.email} {u.email_verified ? <Tag tone="ok">confirmed</Tag> : <>
            <Tag>not confirmed</Tag> <button type="button" className="text-link underline" onClick={() => resend.mutate()}>{resend.isSuccess ? "Sent" : "Resend email"}</button></>}</p>
          <Button busy={saveName.isPending}>Save</Button>
        </form>
      </Card>
      <Card title="Two-factor authentication">
        {codes ? (
          <div className="space-y-3">
            <p className="text-sm">Two-factor is on. Save these recovery codes somewhere safe. Each works once, and this is the only time we show them.</p>
            <pre className="code rounded-md border border-line bg-bg p-3">{codes.join("\n")}</pre>
            <Button onClick={() => navigator.clipboard.writeText(codes.join("\n"))}><Copy className="h-4 w-4" aria-hidden />Copy</Button>
          </div>
        ) : u.totp_enabled ? (
          <form onSubmit={(e) => { e.preventDefault(); disable.mutate(); }} className="space-y-3">
            <p className="text-sm"><Tag tone="ok">On</Tag> Your account asks for an authenticator code at sign-in.</p>
            <Field label="Code from your app (to turn it off)">{(id) => <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" required />}</Field>
            <ErrorNote error={disable.error} />
            <Button variant="danger" busy={disable.isPending}>Turn off two-factor</Button>
          </form>
        ) : setup ? (
          <form onSubmit={(e) => { e.preventDefault(); enable.mutate(); }} className="space-y-3">
            <p className="text-sm">Scan this with Google Authenticator, 1Password, Authy or similar, then enter the 6-digit code.</p>
            <img src={setup.qr} alt="QR code for your authenticator app" className="h-44 w-44 rounded bg-white p-1" />
            <p className="text-xs text-muted">Can't scan? Enter this key: <span className="code break-all text-ink">{setup.secret}</span></p>
            <Field label="6-digit code">{(id) => <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" autoComplete="one-time-code" required />}</Field>
            <ErrorNote error={enable.error} />
            <Button variant="primary" busy={enable.isPending}>Turn on</Button>
          </form>
        ) : (
          <div className="space-y-3">
            <p className="text-sm text-muted">Protect your account with a code from an authenticator app. Recommended for everyone, required for admins.</p>
            <Button variant="primary" onClick={() => startTotp.mutate()} busy={startTotp.isPending}>Set up two-factor</Button>
          </div>
        )}
      </Card>
      {u.has_password && (
        <Card title="Password">
          <form onSubmit={(e) => { e.preventDefault(); changePw.mutate(); }} className="space-y-3">
            <Field label="Current password">{(id) => <Input id={id} type="password" value={pw.current_password} onChange={(e) => setPw({ ...pw, current_password: e.target.value })} autoComplete="current-password" required />}</Field>
            <Field label="New password" hint="At least 12 characters. Signs out your other sessions.">{(id) => <Input id={id} type="password" minLength={12} value={pw.new_password}
              onChange={(e) => setPw({ ...pw, new_password: e.target.value })} autoComplete="new-password" required />}</Field>
            <ErrorNote error={changePw.error} />
            {changePw.isSuccess && <p className="text-sm text-ok">Password changed.</p>}
            <Button busy={changePw.isPending}>Change password</Button>
          </form>
        </Card>
      )}
      <Card title="Your data">
        <p className="text-sm text-muted">Download everything we store about you as JSON, or delete your account. Workspaces where you're the only member are deleted with it.</p>
        <Button className="mt-3" onClick={() => download("/me/export")}><Download className="h-4 w-4" aria-hidden />Export my data</Button>
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); delAcct.mutate(); }} className="mt-5 space-y-3 border-t border-line pt-4">
          {u.has_password && <Field label="Password">{(id) => <Input id={id} type="password" value={del.password} onChange={(e) => setDel({ ...del, password: e.target.value })} />}</Field>}
          <Field label='Type DELETE to confirm'>{(id) => <Input id={id} value={del.confirm} onChange={(e) => setDel({ ...del, confirm: e.target.value })} />}</Field>
          <ErrorNote error={delAcct.error} />
          <Button variant="danger" disabled={del.confirm !== "DELETE"} busy={delAcct.isPending}><Trash2 className="h-4 w-4" aria-hidden />Delete my account</Button>
        </form>
      </Card>
    </div>
  );
}

function Members() {
  const { org, me } = useSession();
  const qc = useQueryClient();
  const isAdmin = roleAtLeast(org?.role, "admin");
  const [email, setEmail] = useState("");
  const [role, setRole] = useState<Role>("member");
  const { data } = useQuery({ queryKey: ["members", org?.id], queryFn: () => api<{ user_id: string; email: string; name: string; role: Role; totp_enabled: boolean }[]>(`/orgs/${org!.id}/members`) });
  const add = useMutation({ mutationFn: () => api(`/orgs/${org!.id}/members`, { body: { email, role } }), onSuccess: () => { setEmail(""); qc.invalidateQueries({ queryKey: ["members"] }); } });
  const setR = useMutation({ mutationFn: (v: { id: string; role: Role }) => api(`/orgs/${org!.id}/members/${v.id}`, { method: "PATCH", body: { role: v.role } }), onSuccess: () => qc.invalidateQueries({ queryKey: ["members"] }) });
  const rm = useMutation({ mutationFn: (id: string) => api(`/orgs/${org!.id}/members/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries() });
  return (
    <Card title="Members">
      <ul className="divide-y divide-line">
        {data?.map((m) => (
          <Row key={m.user_id}>
            <span className="min-w-0 flex-1"><span className="block">{m.name}</span><span className="text-xs text-muted">{m.email}</span></span>
            {!m.totp_enabled && <Tag>no 2FA</Tag>}
            {isAdmin && m.user_id !== me?.user?.id ? (
              <Select aria-label={`Role for ${m.email}`} value={m.role} onChange={(e) => setR.mutate({ id: m.user_id, role: e.target.value as Role })} className="w-auto">
                {["viewer", "member", "admin", "owner"].map((r) => <option key={r} value={r}>{r}</option>)}
              </Select>
            ) : <Tag>{m.role}</Tag>}
            {(isAdmin || m.user_id === me?.user?.id) && <button aria-label={`Remove ${m.email}`} onClick={() => rm.mutate(m.user_id)} className="flex h-10 w-10 items-center justify-center rounded-md text-muted hover:text-danger"><Trash2 className="h-4 w-4" aria-hidden /></button>}
          </Row>
        ))}
      </ul>
      <ErrorNote error={setR.error || rm.error} />
      {isAdmin && (
        <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="mt-4 flex flex-wrap gap-2 border-t border-line pt-4">
          <Input aria-label="Email" type="email" placeholder="teammate@company.com" value={email} onChange={(e) => setEmail(e.target.value)} required className="min-w-[220px] flex-1" />
          <Select aria-label="Role" value={role} onChange={(e) => setRole(e.target.value as Role)} className="w-auto">
            <option value="viewer">Viewer</option><option value="member">Member</option><option value="admin">Admin</option>
          </Select>
          <Button busy={add.isPending}>Add member</Button>
          <p className="w-full text-xs text-muted">They need a JenaVulnTrac account first. Viewers read; members triage and scan; admins manage settings.</p>
          <div className="w-full"><ErrorNote error={add.error} /></div>
        </form>
      )}
    </Card>
  );
}

function Tokens() {
  const { org } = useSession();
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [write, setWrite] = useState(true);
  const [days, setDays] = useState(90);
  const [created, setCreated] = useState<string | null>(null);
  const { data } = useQuery({ queryKey: ["tokens"], queryFn: () => api<{ id: string; name: string; prefix: string; org_id: string; scopes: string[]; expires_at: string; last_used_at: string | null }[]>("/me/tokens") });
  const create = useMutation({ mutationFn: () => api<{ token: string }>("/me/tokens", { body: { name, org_id: org!.id, write, days } }),
    onSuccess: (r) => { setCreated(r.token); setName(""); qc.invalidateQueries({ queryKey: ["tokens"] }); } });
  const revoke = useMutation({ mutationFn: (id: string) => api(`/me/tokens/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["tokens"] }) });
  return (
    <Card title="API tokens">
      <p className="mb-3 text-sm text-muted">For the <span className="code">jvt</span> CLI and CI pipelines. A token works in this workspace only and can't manage your account.</p>
      {created && (
        <div className="mb-4 rounded-md border border-accent/50 bg-accent/10 p-3 text-sm">
          <p className="mb-2">Copy this token now. You won't see it again.</p>
          <div className="flex gap-2"><code className="code flex-1 break-all">{created}</code>
            <Button onClick={() => navigator.clipboard.writeText(created)}><Copy className="h-4 w-4" aria-hidden />Copy</Button></div>
        </div>
      )}
      <ul className="divide-y divide-line">
        {data?.filter((t) => t.org_id === org?.id).map((t) => (
          <Row key={t.id}>
            <span className="flex-1">{t.name} <span className="code text-muted">jvt_{t.prefix}_…</span></span>
            <Tag>{t.scopes.includes("write") ? "read + write" : "read only"}</Tag>
            <span className="text-xs text-muted">used {timeAgo(t.last_used_at)} · expires {new Date(t.expires_at).toLocaleDateString()}</span>
            <Button variant="ghost" onClick={() => revoke.mutate(t.id)}>Revoke</Button>
          </Row>
        ))}
      </ul>
      <form onSubmit={(e) => { e.preventDefault(); create.mutate(); }} className="mt-4 flex flex-wrap items-center gap-2 border-t border-line pt-4">
        <Input aria-label="Token name" placeholder="Name, e.g. github-actions" value={name} onChange={(e) => setName(e.target.value)} required className="min-w-[200px] flex-1" />
        <Select aria-label="Expiry" value={days} onChange={(e) => setDays(Number(e.target.value))} className="w-auto">
          <option value={30}>30 days</option><option value={90}>90 days</option><option value={365}>1 year</option>
        </Select>
        <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={write} onChange={(e) => setWrite(e.target.checked)} />Can upload results</label>
        <Button variant="primary" busy={create.isPending}>Create token</Button>
      </form>
    </Card>
  );
}

function Ai() {
  const { org } = useSession();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["ai", org?.id], queryFn: () => api<{ configured: boolean; kind: string | null; model: string | null; base_url: string; has_key: boolean; anthropic_models: string[] }>(`/orgs/${org!.id}/ai-provider`) });
  const [form, setForm] = useState({ kind: "anthropic", model: "claude-opus-5-5", base_url: "http://localhost:11434", api_key: "" });
  useEffect(() => {
    if (data?.kind) setForm((f) => ({ ...f, kind: data.kind!, model: data.model!, base_url: data.base_url || f.base_url }));
  }, [data]);
  const save = useMutation({ mutationFn: () => api(`/orgs/${org!.id}/ai-provider`, { method: "PUT", body: form }), onSuccess: () => { setForm((f) => ({ ...f, api_key: "" })); qc.invalidateQueries({ queryKey: ["ai"] }); } });
  const remove = useMutation({ mutationFn: () => api(`/orgs/${org!.id}/ai-provider`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["ai"] }) });
  if (!data) return <Spinner />;
  return (
    <Card title="AI assistant (optional)">
      <p className="mb-4 text-sm text-muted">Bring your own model. The assistant explains findings, drafts fixes and flags likely false positives.
        It never changes anything by itself, and secret values are never sent. Your key is stored encrypted.</p>
      <form onSubmit={(e) => { e.preventDefault(); save.mutate(); }} className="max-w-lg space-y-3">
        <Field label="Provider">{(id) => (
          <Select id={id} value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value, model: e.target.value === "anthropic" ? "claude-opus-5-5" : "llama3.1" })}>
            <option value="anthropic">Anthropic Claude (your API key)</option><option value="ollama">Ollama (local model)</option>
          </Select>
        )}</Field>
        {form.kind === "anthropic" ? (
          <>
            <Field label="Model" hint="Opus is the most capable; Haiku is the cheapest.">{(id) => (
              <Select id={id} value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })}>
                {data.anthropic_models.map((m) => <option key={m} value={m}>{m}</option>)}
              </Select>
            )}</Field>
            <Field label="API key" hint={data.has_key && data.kind === "anthropic" ? "A key is saved. Leave blank to keep it." : "From console.anthropic.com"}>
              {(id) => <Input id={id} type="password" value={form.api_key} onChange={(e) => setForm({ ...form, api_key: e.target.value })} autoComplete="off" />}
            </Field>
          </>
        ) : (
          <>
            <Field label="Ollama URL">{(id) => <Input id={id} value={form.base_url} onChange={(e) => setForm({ ...form, base_url: e.target.value })} required />}</Field>
            <Field label="Model name">{(id) => <Input id={id} value={form.model} onChange={(e) => setForm({ ...form, model: e.target.value })} required />}</Field>
          </>
        )}
        <ErrorNote error={save.error} />
        {save.isSuccess && <p className="text-sm text-ok">Saved.</p>}
        <div className="flex gap-2">
          <Button variant="primary" busy={save.isPending}>Save</Button>
          {data.kind && <Button type="button" variant="ghost" onClick={() => remove.mutate()}>Disconnect</Button>}
        </div>
      </form>
    </Card>
  );
}

function Sla() {
  const { org } = useSession();
  const qc = useQueryClient();
  const { data } = useQuery({ queryKey: ["org", org?.id], queryFn: () => api<{ sla_days: Record<string, number | null> }>(`/orgs/${org!.id}`) });
  const [days, setDays] = useState<Record<string, string>>({});
  useEffect(() => {
    if (data) setDays(Object.fromEntries(Object.entries(data.sla_days).map(([k, v]) => [k, v === null ? "" : String(v)])));
  }, [data]);
  const save = useMutation({ mutationFn: () => api(`/orgs/${org!.id}`, { method: "PATCH", body: { sla_days: Object.fromEntries(Object.entries(days).map(([k, v]) => [k, v ? Number(v) : null])) } }),
    onSuccess: () => qc.invalidateQueries() });
  return (
    <Card title="Fix-by deadlines">
      <p className="mb-4 text-sm text-muted">Priorities come from a decision table modeled on CISA's BOD 26-04: is it exploited in the wild (KEV), is the app internet-facing,
        can attacks be automated, and how bad is the impact. You choose how many days each priority gets. Leave P4 blank for "next planned upgrade".</p>
      <form onSubmit={(e) => { e.preventDefault(); save.mutate(); }} className="grid max-w-md grid-cols-[80px_1fr] items-center gap-3">
        {["P0", "P1", "P2", "P3", "P4"].map((p) => (
          <label key={p} className="contents">
            <span className="code" style={{ color: `var(--${p.toLowerCase()})` }}>{p}</span>
            <Input type="number" min={1} max={365} value={days[p] ?? ""} onChange={(e) => setDays({ ...days, [p]: e.target.value })} aria-label={`${p} days`} placeholder="none" />
          </label>
        ))}
        <div className="col-span-2"><ErrorNote error={save.error} />{save.isSuccess && <p className="text-sm text-ok">Saved. New deadlines apply from the next scan.</p>}</div>
        <Button variant="primary" busy={save.isPending} className="col-span-2 w-fit">Save</Button>
      </form>
    </Card>
  );
}

function Notifications() {
  const { org } = useSession();
  const qc = useQueryClient();
  const [form, setForm] = useState({ kind: "webhook", name: "", target: "" });
  const { data } = useQuery({ queryKey: ["channels", org?.id], queryFn: () => api<{ id: string; kind: string; name: string; target: string }[]>(`/orgs/${org!.id}/notifications`) });
  const add = useMutation({ mutationFn: () => api(`/orgs/${org!.id}/notifications`, { body: form }), onSuccess: () => { setForm({ ...form, name: "", target: "" }); qc.invalidateQueries({ queryKey: ["channels"] }); } });
  const rm = useMutation({ mutationFn: (id: string) => api(`/notifications/${id}`, { method: "DELETE" }), onSuccess: () => qc.invalidateQueries({ queryKey: ["channels"] }) });
  return (
    <Card title="Notifications">
      <p className="mb-3 text-sm text-muted">We notify on new P0/P1 findings and when an accepted risk expires. Webhooks work with Slack, Discord and Mattermost.</p>
      <ul className="divide-y divide-line">
        {data?.map((c) => <Row key={c.id}><Tag>{c.kind}</Tag><span className="flex-1">{c.name}</span><span className="code text-muted">{c.target}</span>
          <Button variant="ghost" onClick={() => rm.mutate(c.id)}>Remove</Button></Row>)}
      </ul>
      <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="mt-4 flex flex-wrap gap-2 border-t border-line pt-4">
        <Select aria-label="Kind" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })} className="w-auto">
          <option value="webhook">Webhook</option><option value="email">Email</option>
        </Select>
        <Input aria-label="Name" placeholder="Name" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className="w-40" />
        <Input aria-label="Target" placeholder={form.kind === "webhook" ? "https://hooks.slack.com/…" : "security@company.com"} value={form.target}
          onChange={(e) => setForm({ ...form, target: e.target.value })} required className="min-w-[220px] flex-1" />
        <Button busy={add.isPending}>Add</Button>
        <div className="w-full"><ErrorNote error={add.error} /></div>
      </form>
    </Card>
  );
}

function Domains() {
  const { org } = useSession();
  const qc = useQueryClient();
  const [domain, setDomain] = useState("");
  const { data } = useQuery({ queryKey: ["domains", org?.id], queryFn: () => api<{ id: string; domain: string; verified_at: string | null; record_name: string; record_value: string }[]>(`/orgs/${org!.id}/domains`) });
  const inv = () => qc.invalidateQueries({ queryKey: ["domains"] });
  const add = useMutation({ mutationFn: () => api(`/orgs/${org!.id}/domains`, { body: { domain } }), onSuccess: () => { setDomain(""); inv(); } });
  const verify = useMutation({ mutationFn: (id: string) => api(`/domains/${id}/verify`, { method: "POST" }), onSuccess: inv });
  const rm = useMutation({ mutationFn: (id: string) => api(`/domains/${id}`, { method: "DELETE" }), onSuccess: inv });
  return (
    <Card title="Verified domains">
      <p className="mb-3 text-sm text-muted">Website scans only run against domains you prove you control, so nobody can use JenaVulnTrac to probe someone else's site.
        Add a DNS TXT record, then press Verify. Verification lasts 30 days between scans.</p>
      <ul className="divide-y divide-line">
        {data?.map((d) => (
          <li key={d.id} className="space-y-2 py-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="code flex-1">{d.domain}</span>
              {d.verified_at ? <Tag tone="ok">verified {timeAgo(d.verified_at)}</Tag> : <Tag>not verified</Tag>}
              <Button onClick={() => verify.mutate(d.id)} busy={verify.isPending && verify.variables === d.id}>Verify</Button>
              <Button variant="ghost" onClick={() => rm.mutate(d.id)}>Remove</Button>
            </div>
            {!d.verified_at && <p className="code rounded-md bg-bg p-2 text-xs break-all">TXT  {d.record_name}  "{d.record_value}"</p>}
          </li>
        ))}
      </ul>
      <ErrorNote error={verify.error} />
      <form onSubmit={(e) => { e.preventDefault(); add.mutate(); }} className="mt-4 flex flex-wrap gap-2 border-t border-line pt-4">
        <Input aria-label="Domain" placeholder="app.example.com" value={domain} onChange={(e) => setDomain(e.target.value)} required className="min-w-[220px] flex-1" />
        <Button busy={add.isPending}>Add domain</Button>
        <div className="w-full"><ErrorNote error={add.error} /></div>
      </form>
    </Card>
  );
}

function Audit() {
  const { org } = useSession();
  const { data, isLoading } = useQuery({ queryKey: ["audit", org?.id], queryFn: () => api<{ id: number; action: string; actor: string | null; target_type: string; target_id: string; ip: string; created_at: string }[]>(`/orgs/${org!.id}/audit-log`) });
  if (isLoading) return <Spinner />;
  return (
    <Card title="Audit log">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[600px] text-sm">
          <thead className="text-left text-xs text-muted"><tr><th className="py-2 font-medium">When</th><th className="font-medium">Who</th><th className="font-medium">Action</th><th className="font-medium">Target</th><th className="font-medium">IP</th></tr></thead>
          <tbody className="divide-y divide-line">
            {data?.map((a) => (
              <tr key={a.id}><td className="py-2 text-muted">{new Date(a.created_at).toLocaleString()}</td><td>{a.actor ?? "system"}</td>
                <td className="code">{a.action}</td><td className="code text-muted">{a.target_type}</td><td className="code text-muted">{a.ip}</td></tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export default function Settings() {
  const { me, org, isDemo } = useSession();
  const [params, setParams] = useSearchParams();
  if (!me?.user || isDemo) return <Navigate to="/app" replace />;
  const admin = roleAtLeast(org?.role, "admin");
  const member = roleAtLeast(org?.role, "member");
  const tabs: { id: Tab; label: string }[] = [
    { id: "account", label: "Account & security" }, ...(member ? [{ id: "members" as Tab, label: "Members" }] : []),
    { id: "tokens", label: "API tokens" },
    ...(admin ? [{ id: "ai" as Tab, label: "AI" }, { id: "sla" as Tab, label: "Deadlines" }, { id: "notifications" as Tab, label: "Notifications" },
      { id: "domains" as Tab, label: "Domains" }, { id: "audit" as Tab, label: "Audit log" }] : []),
  ];
  const tab = (tabs.find((t) => t.id === params.get("tab"))?.id ?? "account") as Tab;
  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">Settings</h1>
        <p className="text-sm text-muted">{org?.name} · you are {org?.role}</p>
      </div>
      <Tabs<Tab> tabs={tabs} value={tab} onChange={(t) => setParams({ tab: t })} />
      {tab === "account" && <Account />}
      {tab === "members" && <Members />}
      {tab === "tokens" && <Tokens />}
      {tab === "ai" && <Ai />}
      {tab === "sla" && <Sla />}
      {tab === "notifications" && <Notifications />}
      {tab === "domains" && <Domains />}
      {tab === "audit" && <Audit />}
    </div>
  );
}
