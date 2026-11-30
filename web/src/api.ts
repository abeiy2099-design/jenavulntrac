// Thin fetch wrapper: same-origin cookie session + CSRF header on writes. No tokens in localStorage.

let csrfToken: string | null = null;
export const setCsrf = (t: string | null) => {
  csrfToken = t;
};

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
  }
}

function detailText(detail: unknown): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map((d: { loc?: string[]; msg?: string }) => `${(d.loc ?? []).slice(-1)[0] ?? "field"}: ${d.msg ?? "invalid"}`)
      .join("; ");
  }
  return "Request failed";
}

export async function api<T = unknown>(path: string, opts: { method?: string; body?: unknown; form?: FormData } = {}): Promise<T> {
  const method = opts.method ?? (opts.body || opts.form ? "POST" : "GET");
  const headers: Record<string, string> = {};
  if (method !== "GET" && csrfToken) headers["X-CSRF-Token"] = csrfToken;
  let body: BodyInit | undefined;
  if (opts.form) body = opts.form;
  else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  const res = await fetch(`/api/v1${path}`, { method, headers, body, credentials: "same-origin" });
  if (!res.ok) {
    let msg = res.statusText;
    try {
      msg = detailText((await res.json()).detail);
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const download = (path: string) => {
  window.location.href = `/api/v1${path}`;
};

// ---- types (mirrors the API) ---------------------------------------------------------
export type Priority = "P0" | "P1" | "P2" | "P3" | "P4";
export type FindingType = "sca" | "secret" | "sast" | "iac" | "image" | "dast";
export type Role = "owner" | "admin" | "member" | "viewer";

export interface OrgRef { id: string; name: string; slug: string; role: Role; is_demo: boolean }
export interface Me {
  user: null | { id: string; email: string; name: string; email_verified: boolean; totp_enabled: boolean;
    is_admin: boolean; has_password: boolean; github_linked: boolean };
  mfa_required: boolean;
  csrf: string | null;
  orgs: OrgRef[];
  demo_org_id?: string | null;
  config?: { github_login: boolean; signup: boolean; demo_mode: boolean; dast: boolean };
}
export interface Project {
  id: string; org_id: string; name: string; description: string; internet_facing: boolean; criticality: string;
  tags: string[]; created_at: string; open_by_priority: Partial<Record<Priority, number>>; open_total: number;
  last_scan: null | { id: string; status: string; created_at: string };
  targets?: Target[];
}
export interface Target { id: string; kind: "repo" | "upload" | "image" | "website"; ref: string; branch: string;
  scan_history: boolean; schedule: string; next_run_at: string | null; created_at: string }
export interface EngineRun { engine: string; status: string; version?: string; duration_s?: number; error?: string; count?: number }
export interface Scan {
  id: string; project_id: string; target_id: string | null; status: string; phase: string; trigger: string;
  source_label: string; commit_sha: string; is_complete: boolean; error: string; scanner_runs: EngineRun[];
  created_at: string; started_at: string | null; finished_at: string | null; has_sbom: boolean;
  stats: { raw?: number; unique?: number; new?: number; fixed?: number; reopened?: number; ignored?: number;
    groups?: number; noise_reduction?: number; components?: number; by_priority?: Partial<Record<Priority, number>>;
    by_type?: Partial<Record<FindingType, number>> };
}
export interface Finding {
  id: string; project_id: string; type: FindingType; rule_id: string; title: string; severity: string;
  priority: Priority; priority_reason: string; state: string; due_at: string | null; in_kev: boolean;
  epss: number | null; epss_percentile: number | null; package: string; installed_version: string;
  fixed_version: string; location: { file?: string; start_line?: number; end_line?: number; url?: string;
    method?: string; param?: string; resource?: string; image?: string; commit?: string };
  sources: string[]; vuln_ids: string[]; cvss_score: number | null; first_seen_at: string; last_seen_at: string;
  group_key: string; owner_id: string | null;
}
export interface AiResult { [k: string]: string | undefined; model?: string; generated_at?: string }
export interface FindingDetail extends Finding {
  description: string; cvss_vector: string; cwe: string[]; references: string[]; remediation: string;
  state_reason: string; risk_accepted_until: string | null; fixed_at: string | null; fingerprint: string;
  evidence: { snippet?: string; secret_preview?: string; also_matched?: string[]; confidence?: string };
  ai: Partial<Record<"explain" | "fix" | "triage", AiResult>>;
  project: { id: string; name: string; internet_facing: boolean } | null;
  events: { id: string; kind: string; from: string; to: string; body: string; actor: string; created_at: string }[];
}
export interface Page<T> { total: number; items: T[] }
