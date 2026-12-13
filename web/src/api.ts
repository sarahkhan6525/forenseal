// Thin client for the coordinator API (proxied to 127.0.0.1:8000 by Vite).

export type User = { username: string; name: string; role: string; is_admin: boolean; public_key: string };
export type Reason = { attestor: number; name: string; reason: string };

export class ApiError extends Error {
  status: number;
  reasons: Reason[];
  constructor(status: number, message: string, reasons: Reason[] = []) {
    super(message);
    this.status = status;
    this.reasons = reasons;
  }
}

const SESSION = 'pqcoc.session';
export const SESSION_ENDED = 'pqcoc:session-ended';

export function getSession(): { token: string; user: User } | null {
  try {
    const raw = localStorage.getItem(SESSION);
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setSession(s: { token: string; user: User } | null) {
  try {
    if (s) localStorage.setItem(SESSION, JSON.stringify(s));
    else localStorage.removeItem(SESSION);
  } catch {
    /* ignore */
  }
}

async function request<T>(method: string, path: string, body?: unknown, form?: FormData): Promise<T> {
  const headers: Record<string, string> = {};
  const s = getSession();
  if (s) headers.Authorization = `Bearer ${s.token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(`/api${path}`, { method, headers, body: form ?? (body !== undefined ? JSON.stringify(body) : undefined) });
  } catch {
    throw new ApiError(0, 'Cannot reach the Forenseal server. Is it running (bash scripts/start.sh)?');
  }
  const text = await res.text();
  let data: any = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }
  if (!res.ok) {
    if (res.status === 401 && path !== '/auth/login' && getSession()) {
      // Session no longer valid (expired, or the lab was reset): go back to the welcome screen.
      setSession(null);
      window.dispatchEvent(new Event(SESSION_ENDED));
    }
    const detail = typeof data?.detail === 'string' ? data.detail : Array.isArray(data?.detail) ? data.detail.map((d: any) => d.msg).join('; ') : res.statusText;
    throw new ApiError(res.status, detail, data?.reasons ?? []);
  }
  return data as T;
}

export const api = {
  get: <T,>(p: string) => request<T>('GET', p),
  post: <T,>(p: string, body?: unknown) => request<T>('POST', p, body ?? {}),
  form: <T,>(p: string, form: FormData) => request<T>('POST', p, undefined, form),
  put: <T,>(p: string, body: unknown) => request<T>('PUT', p, body),
  async blob(p: string): Promise<Blob> {
    const s = getSession();
    const res = await fetch(`/api${p}`, { headers: s ? { Authorization: `Bearer ${s.token}` } : {} });
    if (!res.ok) throw new ApiError(res.status, 'Download failed');
    return res.blob();
  },
};

export type Digest = { sha3_256: string; sha256: string; size: number };
export type EventBody = {
  v: number; type: 'INTAKE' | 'TRANSFER' | 'DERIVE'; eid: string; seq: number; prev: string | null; digest: Digest;
  from: string | null; to: string; parents: { eid: string; event_hash: string }[]; tool: { name: string; version: string } | null;
  meta: Record<string, string>; period: number; time: string;
};
export type Draft = {
  id: string; type: EventBody['type']; eid: string; title: string; status: string; creator: string;
  from: string | null; to: string; body: EventBody; sign_bytes_b64: string; consents: { handler: string; role: string }[];
  reason: { message: string; reasons?: Reason[]; by?: string; votes?: OperatorVote[] } | null; created: string; updated: string;
};
export type OperatorVote = { attestor: number; name: string; state: 'approved' | 'waiting' | 'refused'; reason: string };
export type SealTiming = { votes_ms: number; threshold_sign_ms: number; verify_ms: number; commit_ms: number; total_ms: number; attempts: number; messages: number; bytes: number };
export type SealResult = { draft: Draft; pending?: boolean; sealed?: { log_index: number; signers: number[]; period: number; record_hash: string }; timing?: SealTiming | null };
export type ChainEntry = {
  log_index: number; type: string; seq: number; from: string | null; to: string; time: string; period: number;
  signers: number[]; meta: Record<string, string>; tool: { name: string; version: string } | null; parents: string[];
  event_hash: string; record_hash: string;
};
export type ItemDetail = {
  eid: string; title: string; digest: Digest; file_name: string; holder: string; seq: number; parents: string[];
  children: string[]; created_by: string; created: string; chain: ChainEntry[]; case_id: string; evidence_type: string;
  legacy: { md5: string; sha1: string }; intake_meta: Record<string, string>;
};
export type ItemSummary = {
  eid: string; title: string; holder: string; seq: number; file_name: string; parents: string[]; created: string; size: number;
  case_id: string; evidence_type: string; sha256: string; created_by: string; seal_no: string; location: string;
  last_event: string; last_time: string; last_from: string | null;
};
export type AdminUser = User & { created: string; cert_hash: string; holding: number; registered_items: number; server_key_copy: boolean; last_seen: string | null };
export type Stats = { items: number; held_by_me: number; pending_for_me: number; sealed: number; refused: number; cases: number; attestors_up: number; t: number; n: number; period: number; awaiting_committee: number };
export type LookupHit = { eid: string; title: string; holder: string; matched: string; case_id: string };
export type AccessEntry = { username: string; action: string; created: string };
export type ReportData = {
  lab_name: string; generated_at: string; generated_by: { name: string; role: string } | null; item: ItemDetail;
  people: Record<string, { name: string; role: string }>; verification: Report; parents: ItemDetail[];
  committee: { t: number; n: number; attestors: string[]; genesis_fingerprint: string; periods: { period: number; started: string; ended: string | null; key_fingerprint: string }[] };
};
export type Check = { id: string; title: string; status: 'pass' | 'fail' | 'warning' | 'not_applicable'; details: string[] };
export type Report = {
  verdict: 'pass' | 'fail'; subject: string; checks: Check[]; periods: number[];
  timeline: { log_index: number; type: string; eid: string; seq: number; from: string | null; to: string; time: string; period: number; signers: number[]; tool: { name: string; version: string } | null; parents: string[] }[];
};
export type StegoFinding = { level: 'alert' | 'warn' | 'info'; text: string };
export type StegoReport = {
  tool: string; size: number; sha256: string; image: boolean; format?: string; width?: number; height?: number; mode?: string;
  lossless?: boolean; verdict: 'hidden_data' | 'suspicious' | 'custody_mark' | 'clean' | 'not_image'; summary: string;
  findings: StegoFinding[]; lsb_plane?: string; carvable: ('trailing' | 'lsb')[];
  trailing?: { offset: number; bytes: number; kind: string; ext: string; preview: string } | null;
  chi_square?: { stream: string; curve: number[]; sequential_fraction: number } | null;
  rs?: { per_channel: Record<string, number>; mean: number; max: number } | null;
  bands?: { profile: number[]; top_bands: number; estimated_bytes: number } | null;
  header?: { layout: string; bytes: number | null; kind: string; preview: string; stream: string } | null;
  custody_mark?: { payload: Record<string, string>; bits: number; uncertain_bits: number } | null;
};
export type TraceResult = {
  file_name: string; size: number; sha256: string; found: boolean; message: string;
  mark?: { release_id: string; source: string; issued_to: string; issued_by: string; issued_at: string; uncertain_bits: number };
  people?: Record<string, { name: string; role: string } | null>;
  release?: {
    copy_eid: string; source_eid: string; log_index: number; period: number; signers: number[]; time: string; purpose: string;
    issued_sha256: string; identical: boolean; verdict: 'pass' | 'fail' | null;
  } | null;
};
export type Meta = {
  t: number; n: number; roles: string[]; evidence_types: string[]; lab_name: string; period: number; has_users: boolean;
  can_register: string[]; can_extract: string[]; can_mark?: string[]; can_trace?: string[];
  attestors: { id: number; name: string; console_url: string }[];
};
