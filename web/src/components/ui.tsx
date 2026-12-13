import { useEffect, useState } from 'react';
import { ApiError, api, type Digest, type User } from '../api';
import { KEY_EVENT, getUnlocked, type KeyPair } from '../lib/keys';

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const e = error as ApiError;
  return (
    <div className="callout alert" role="alert">
      <b>{e.message || String(error)}</b>
      {e.reasons && e.reasons.length > 0 && (
        <ul>
          {e.reasons.map((r) => (
            <li key={r.attestor}>
              <b>{r.name}:</b> {r.reason}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function fmtTime(iso: string) {
  try {
    return new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  } catch {
    return iso;
  }
}

export function fmtSize(n: number) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MB`;
  return `${(n / 1024 ** 3).toFixed(2)} GB`;
}

export function DigestView({ d }: { d: Digest }) {
  return (
    <dl className="kv">
      <dt>SHA3-256</dt>
      <dd className="hash">{d.sha3_256}</dd>
      <dt>SHA-256</dt>
      <dd className="hash">{d.sha256}</dd>
      <dt>Size</dt>
      <dd className="num">{fmtSize(d.size)} ({d.size.toLocaleString()} bytes)</dd>
    </dl>
  );
}

const STATUS: Record<string, [string, string]> = {
  awaiting_signature: ['tape', 'Awaiting signature'],
  awaiting_receiver: ['tape', 'Awaiting receiver'],
  sealing: ['info', 'Committee checking'],
  awaiting_committee: ['tape', 'Awaiting attestor operators'],
  sealed: ['seal', 'Sealed'],
  refused: ['alert', 'Refused by committee'],
  declined: ['', 'Declined'],
};

export function StatusBadge({ status }: { status: string }) {
  const [cls, label] = STATUS[status] ?? ['', status];
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function TypeBadge({ type }: { type: string }) {
  const label = type === 'INTAKE' ? 'Intake' : type === 'TRANSFER' ? 'Handover' : type === 'DERIVE' ? 'Extraction' : type;
  return <span className="badge info">{label}</span>;
}

export function SealLine({ signers, period, attestors }: { signers: number[]; period: number; attestors?: Record<number, string> }) {
  return (
    <span className="seal" title="One threshold ML-DSA-44 signature produced jointly by these attestors">
      <span className="badge seal">Sealed</span>
      by {signers.map((s) => attestors?.[s] ?? `attestor ${s}`).join(', ')} · key period {period}
    </span>
  );
}

let handlerCache: Record<string, User> | null = null;

export function useHandlers(): Record<string, User> {
  const [map, setMap] = useState<Record<string, User>>(handlerCache ?? {});
  useEffect(() => {
    api
      .get<User[]>('/handlers')
      .then((list) => {
        handlerCache = Object.fromEntries(list.map((u) => [u.username, u]));
        setMap(handlerCache);
      })
      .catch(() => {});
  }, []);
  return map;
}

export function Person({ id, map }: { id: string | null; map: Record<string, User> }) {
  if (!id) return <span className="muted">—</span>;
  const u = map[id];
  return (
    <span title={u ? `${u.role} · @${id}` : id}>
      {u ? u.name : id}
      {u && <span className="muted small"> ({u.role})</span>}
    </span>
  );
}

export function usePoll<T>(fn: () => Promise<T>, ms: number, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let alive = true;
    const run = () =>
      fn()
        .then((d) => alive && (setData(d), setError(null)))
        .catch((e) => alive && setError(e));
    run();
    const t = window.setInterval(run, ms);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);
  return { data, error, refresh: () => setTick((x) => x + 1) };
}

export function saveJson(name: string, value: unknown) {
  const blob = new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  URL.revokeObjectURL(a.href);
}

/** The signed-in person's unlocked signing key; updates when it gets unlocked. */
export function useSigningKey(username: string | undefined): KeyPair | null {
  const [key, setKey] = useState<KeyPair | null>(username ? getUnlocked(username) : null);
  useEffect(() => {
    const update = () => setKey(username ? getUnlocked(username) : null);
    update();
    window.addEventListener(KEY_EVENT, update);
    return () => window.removeEventListener(KEY_EVENT, update);
  }, [username]);
  return key;
}
