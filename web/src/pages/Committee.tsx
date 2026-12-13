import { useState } from 'react';
import { api } from '../api';
import { useAuth } from '../App';
import { CommitteeRing } from '../components/forensic';
import { ErrorBox, fmtTime, usePoll } from '../components/ui';

type Attestor = {
  id: number; name: string; online: boolean; paused: boolean; period?: number; log_size?: number; handlers?: number; items?: number;
  signer?: { loaded: boolean; period?: number; public_key_sha256?: string } | null;
  remote: boolean; address: string; console_url: string; host?: string | null; computer?: string; waiting_for_operator?: number;
};
type Decision = {
  record_hash: string; kind: string; label: string; time: string; sealed: boolean;
  votes: { attestor: number; approve: boolean; waiting?: boolean; reason: string }[];
};
const POLICY: Record<string, string> = { court: 'court submissions', release: 'releases from the evidence room', 'key-change': 'committee key changes' };
type View = {
  t: number; n: number; period: number; log_size: number; attestors: Attestor[]; decisions: Decision[];
  operator_approval: string[]; pending_rotation: { status: string; created: string } | null;
  periods: { period: number; public_key: string; started: string; ended: string | null }[];
  anchors: { index: number; size: number; root: string; stamps: number; created: string }[];
};

export default function Committee() {
  const { user } = useAuth();
  const { data, error, refresh } = usePoll(() => api.get<View>('/committee'), 3000);
  const [busy, setBusy] = useState('');
  const [actionError, setActionError] = useState<unknown>(null);
  const [note, setNote] = useState('');
  const [confirmRotate, setConfirmRotate] = useState(false);
  const admin = user!.is_admin;

  const run = async (label: string, fn: () => Promise<unknown>) => {
    setBusy(label);
    setActionError(null);
    setNote('');
    try {
      const r: any = await fn();
      if (r?.message) setNote(r.message);
      if (r?.pending) setNote('Key change prepared. New shares were delivered to every attestor; it is sealed as soon as enough attestor operators approve it in their consoles.');
      if (r?.period) setNote(`Key period ${r.period} started. Old shares deleted; ${r.closing_size} records of the old period are sealed in the handover certificate.`);
      refresh();
    } catch (e) {
      setActionError(e);
    }
    setBusy('');
  };

  if (!data) return <div className="page">{error ? <ErrorBox error={error} /> : <div className="empty">Loading…</div>}</div>;
  const up = data.attestors.filter((a) => a.online && !a.paused).length;
  const names = Object.fromEntries(data.attestors.map((a) => [a.id, a.name]));

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <span className="eyebrow">Attestation committee</span>
          <h1>Who can seal the record</h1>
          <p>
            Each attestor checks every record independently and holds one share of the committee key. Any {data.t} of {data.n} together produce one
            ML-DSA-44 signature; fewer cannot, and no attestor ever signs two different next steps for the same item.
          </p>
        </div>
      </div>
      <ErrorBox error={actionError} />
      {note && <div className="callout seal">{note}</div>}
      {busy && <div className="callout">{busy}</div>}
      {data.pending_rotation && (
        <div className={`callout ${data.pending_rotation.status.startsWith('refused') ? 'alert' : 'tape'}`}>
          <b>Committee key change {data.pending_rotation.status.startsWith('refused') ? 'refused' : 'waiting for attestor operators'}.</b>{' '}
          {data.pending_rotation.status.startsWith('refused')
            ? data.pending_rotation.status
            : `Each operator approves it in their attestor console; ${data.t} approvals complete it.`}
        </div>
      )}

      <section className="card">
        <div className="ring-wrap">
          <CommitteeRing nodes={data.attestors.map((a) => ({ id: a.id, name: a.name, up: a.online && !a.paused }))} t={data.t} />
          <div className="stack">
            <div className={`callout ${up >= data.t ? 'seal' : 'alert'}`}>
              <b>
                {up} of {data.n} attestors available
              </b>{' '}
              · {up >= data.t ? 'the committee can seal records' : `sealing is blocked until ${data.t} are available`}
            </div>
            <div className="attestors">
              {data.attestors.map((a) => {
                const state = !a.online ? ['alert', 'Unreachable'] : a.paused ? ['tape', 'Offline (demo)'] : ['seal', 'Online'];
                return (
                  <div key={a.id} className={`attestor ${a.online && !a.paused ? '' : 'off'}`}>
                    <div className="spread">
                      <b>
                        <span className="mono" style={{ color: 'var(--tape)' }}>
                          A{a.id}
                        </span>{' '}
                        {a.name}
                      </b>
                      <span className={`badge ${state[0]}`}>{state[1]}</span>
                    </div>
                    <span className="where">
                      <span className={`badge ${a.remote ? 'info' : ''}`}>{a.remote ? 'Own laptop' : 'Lab computer'}</span>
                      <span>
                        <b>{a.computer || a.host || a.address}</b>
                        {a.remote ? ` · ${a.address}` : ''}
                      </span>
                    </span>
                    <span className="small muted mono">
                      period {a.period ?? '?'} · log {a.log_size ?? '?'} · share {a.signer?.loaded ? 'loaded' : 'missing'}
                    </span>
                    <div className="row" style={{ gap: 6 }}>
                      {a.online && (
                        <a className="btn small" href={a.console_url} target="_blank" rel="noreferrer">
                          Operator console ↗
                        </a>
                      )}
                      {!!a.waiting_for_operator && <span className="badge tape">{a.waiting_for_operator} waiting</span>}
                    </div>
                    {admin && a.online && (
                      <button className="btn small" disabled={!!busy} onClick={() => run('Updating…', () => api.post(`/admin/attestors/${a.id}/pause`, { paused: !a.paused }))}>
                        {a.paused ? 'Bring back online' : 'Take offline (demo)'}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      <section className="card">
        <h2>Human approval</h2>
        <p className="small muted" style={{ marginTop: 0 }}>
          {data.operator_approval.length
            ? `Records are checked automatically by every attestor. In addition, ${data.operator_approval.map((p) => POLICY[p] ?? p).join(', ')} wait until ${data.t} attestor operators approve them, each in their own console (password-protected, one per attestor; it also opens on a phone).`
            : 'Operator approval is switched off: every record is checked and sealed automatically.'}{' '}
          Attestors can run on this computer or on their own laptops (README: “Running on several laptops”); the committee works the same way.
        </p>
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Votes on recent records</h2>
          <span className="muted small">{data.log_size} records sealed in total</span>
        </div>
        {data.decisions.length === 0 ? (
          <div className="empty">No votes yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Record</th>
                  <th>Votes</th>
                  <th>Outcome</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {data.decisions.map((d) => (
                  <tr key={d.record_hash}>
                    <td>
                      {d.label}
                      {d.votes.some((v) => !v.approve && !v.waiting) && (
                        <ul className="small muted" style={{ margin: '4px 0 0', paddingLeft: 16 }}>
                          {d.votes
                            .filter((v) => !v.approve && !v.waiting)
                            .map((v) => (
                              <li key={v.attestor}>
                                {names[v.attestor]}: {v.reason}
                              </li>
                            ))}
                        </ul>
                      )}
                    </td>
                    <td>
                      <div className="votes">
                        {d.votes.map((v) => (
                          <span key={v.attestor} className={`vote ${v.approve ? 'yes' : v.waiting ? 'wait' : 'no'}`} title={`${names[v.attestor]}: ${v.approve ? 'approved' : v.reason}`}>
                            {v.attestor}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      {d.sealed ? (
                        <span className="badge seal">Sealed</span>
                      ) : d.votes.some((v) => v.waiting) ? (
                        <span className="badge tape">Awaiting operators</span>
                      ) : (
                        <span className="badge alert">Refused</span>
                      )}
                    </td>
                    <td className="small">{fmtTime(d.time)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <div className="grid">
        <section className="card">
          <div className="card-head">
            <h2>Key periods</h2>
            {admin && !confirmRotate && (
              <button className="btn small" disabled={!!busy} onClick={() => setConfirmRotate(true)}>
                Change committee key
              </button>
            )}
          </div>
          {confirmRotate && (
            <div className="callout tape">
              New shares are created, the committee seals a handover certificate covering every record of period {data.period}, and the old shares are
              deleted from every signer.
              <div className="row" style={{ marginTop: 8 }}>
                <button className="btn primary small" onClick={() => (setConfirmRotate(false), run('Changing the committee key…', () => api.post('/admin/rotate')))}>
                  Change key now
                </button>
                <button className="btn small ghost" onClick={() => setConfirmRotate(false)}>
                  Cancel
                </button>
              </div>
            </div>
          )}
          <div className="table-wrap">
          <table>
            <tbody>
              {data.periods.map((p) => (
                <tr key={p.period}>
                  <td className="mono">
                    <b>P{p.period}</b>
                  </td>
                  <td className="small">{p.ended ? `${fmtTime(p.started)} – ${fmtTime(p.ended)}` : `since ${fmtTime(p.started)}`}</td>
                  <td>{p.ended ? <span className="badge">closed · shares destroyed</span> : <span className="badge seal">current</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </section>

        <section className="card">
          <div className="card-head">
            <h2>Archive anchors</h2>
            {admin && (
              <button className="btn small" disabled={!!busy} onClick={() => run('Stamping an anchor…', () => api.post('/admin/anchor'))}>
                Stamp anchor now
              </button>
            )}
          </div>
          <p className="small muted">A Merkle root of the whole log, stamped by every attestor with SLH-DSA: a second, hash-based family of post-quantum signatures.</p>
          {data.anchors.length === 0 ? (
            <div className="empty">No anchors yet (one is stamped automatically every 5 minutes).</div>
          ) : (
            <div className="table-wrap">
            <table>
              <tbody>
                {data.anchors.map((a) => (
                  <tr key={a.index}>
                    <td className="mono">#{a.index}</td>
                    <td className="small">
                      {a.size} records · {a.stamps} stamps
                    </td>
                    <td className="hash small muted">{a.root.slice(0, 12)}…</td>
                    <td className="small">{fmtTime(a.created)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
