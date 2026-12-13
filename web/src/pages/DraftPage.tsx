import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, type Draft, type ItemDetail, type Meta, type SealResult, type SealTiming } from '../api';
import { useAuth } from '../App';
import { HashBarcode, SealStamp } from '../components/forensic';
import OperatorProgress from '../components/Operators';
import { IconCheck, IconX } from '../components/icons';
import { DigestView, ErrorBox, Person, StatusBadge, TypeBadge, fmtTime, useHandlers, useSigningKey } from '../components/ui';
import { digestBlob, sameDigest, short, type Digest } from '../lib/hash';
import { signBody } from '../lib/keys';

export const META_LABELS: Record<string, string> = {
  title: 'Description', case_id: 'Case / FIR', evidence_type: 'Evidence type', location: 'Seized at', seal_no: 'Seal / bag no.',
  acquisition_tool: 'Acquisition tool', description: 'Notes', file_name: 'File name', purpose: 'Purpose',
  release_id: 'Release no.', issued_to: 'Issued to', mark: 'Custody mark', stego_method: 'Hidden in', source_sha256: 'Source SHA-256',
};

export default function DraftPage() {
  const { id } = useParams();
  const { user } = useAuth();
  const people = useHandlers();
  const key = useSigningKey(user?.username);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState('');
  const [sealed, setSealed] = useState<SealResult['sealed'] | null>(null);
  const [timing, setTiming] = useState<{ t: SealTiming | null; client: number } | null>(null);
  const [received, setReceived] = useState<{ digest: Digest; source: string } | null>(null);
  const [progress, setProgress] = useState<number | null>(null);
  const [showRaw, setShowRaw] = useState(false);

  const load = () =>
    api
      .get<Draft>(`/drafts/${id}`)
      .then((d) => {
        setDraft((prev) => {
          // Sealed while we watched the operators approve: show the fresh committee stamp.
          if (prev?.status === 'awaiting_committee' && d.status === 'sealed') {
            api
              .get<ItemDetail>(`/items/${d.eid}`)
              .then((it) => {
                const last = it.chain[it.chain.length - 1];
                if (last) setSealed({ log_index: last.log_index, signers: last.signers, period: last.period, record_hash: last.record_hash });
              })
              .catch(() => {});
          }
          return d;
        });
      })
      .catch(setError);
  const waiting = draft?.status === 'awaiting_committee';
  useEffect(() => {
    load();
    api.get<Meta>('/meta').then(setMeta).catch(() => {});
    const t = window.setInterval(load, waiting ? 1500 : 4000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [id, waiting]);

  if (!draft) return <div className="page">{error ? <ErrorBox error={error} /> : <div className="empty">Loading…</div>}</div>;

  const me = user!.username;
  const isCreatorTurn = draft.status === 'awaiting_signature' && draft.creator === me;
  const isReceiverTurn = draft.status === 'awaiting_receiver' && draft.to === me;
  const matches = received ? sameDigest(received.digest, draft.body.digest) : null;

  const act = async (path: 'sign' | 'accept') => {
    if (!key) return;
    setError(null);
    try {
      const sig = signBody(key, draft.body, draft.sign_bytes_b64);
      setBusy(path === 'accept' || draft.type !== 'TRANSFER' ? `Committee is verifying and sealing (${meta?.t} of ${meta?.n} must agree)…` : 'Sending your signature…');
      const t0 = performance.now();
      const r = await api.post<SealResult>(`/drafts/${draft.id}/${path}`, { sig });
      if (r.sealed) setTiming({ t: r.timing ?? null, client: performance.now() - t0 });
      setDraft(r.draft);
      if (r.sealed) setSealed(r.sealed);
    } catch (err) {
      setError(err);
      load();
    } finally {
      setBusy('');
    }
  };

  const decline = async () => {
    try {
      await api.post(`/drafts/${draft.id}/decline`, { reason: 'Declined by ' + me });
      load();
    } catch (err) {
      setError(err);
    }
  };

  const hashFile = async (blob: Blob, source: string) => {
    setReceived(null);
    setProgress(0);
    try {
      setReceived({ digest: await digestBlob(blob, setProgress), source });
    } catch (err) {
      setError(err);
    }
    setProgress(null);
  };

  const b = draft.body;
  const roles = b.type === 'TRANSFER' ? (['from', 'to'] as const) : (['to'] as const);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <div className="row">
            <TypeBadge type={draft.type} />
            <StatusBadge status={draft.status} />
            <span className="mono small muted">{draft.eid}</span>
          </div>
          <h1 style={{ marginTop: 8 }}>{draft.title}</h1>
          <p>
            {b.type === 'TRANSFER' ? 'Custody handover form' : b.tool?.name === 'Forenseal custody mark' ? 'Working-copy release record' : b.type === 'DERIVE' ? 'Extraction record' : 'Evidence intake record'} · record no. {b.seq + 1} ·{' '}
            {fmtTime(b.time)}
          </p>
        </div>
        {draft.status === 'sealed' && (
          <Link className="btn primary" to={`/items/${draft.eid}`}>
            Open evidence
          </Link>
        )}
      </div>

      {(sealed || draft.status === 'sealed') && (
        <div className={`callout seal row ${sealed ? 'fresh-seal' : ''}`} style={{ gap: 16 }}>
          {sealed && <SealStamp signers={sealed.signers} n={meta?.n ?? 4} period={sealed.period} fresh />}
          <div>
            <b>Sealed by the committee.</b>
            {sealed && (
              <p className="small">
                {sealed.signers.map((s) => meta?.attestors[s]?.name ?? `A${s}`).join(', ')} produced one threshold ML-DSA-44 signature · log entry #{sealed.log_index}
              </p>
            )}
            {timing && (
              <p className="small mono seal-timing">
                Sealed in {timing.client.toFixed(0)} ms
                {timing.t && (
                  <>
                    {' '}· attestor checks {timing.t.votes_ms.toFixed(0)} ms · threshold signing {timing.t.threshold_sign_ms.toFixed(0)} ms · seal check{' '}
                    {timing.t.verify_ms.toFixed(1)} ms · {timing.t.messages} messages, {(timing.t.bytes / 1024).toFixed(0)} KiB · seal 2,420 bytes
                  </>
                )}
              </p>
            )}
          </div>
        </div>
      )}
      {draft.status === 'awaiting_committee' && (
        <OperatorProgress votes={draft.reason?.votes ?? []} t={meta?.t ?? 3} n={meta?.n ?? 4} />
      )}
      {draft.status === 'refused' && draft.reason && <ErrorBox error={{ message: draft.reason.message, reasons: draft.reason.reasons ?? [] }} />}
      {draft.status === 'declined' && <div className="callout">Declined{draft.reason?.by ? ` by ${draft.reason.by}` : ''}.</div>}

      <div className="cols-2">
        <section className="card">
          <h2>Record</h2>
          <dl className="kv">
            {b.type === 'TRANSFER' && (
              <>
                <dt>Released by</dt>
                <dd>
                  <Person id={b.from} map={people} />
                </dd>
              </>
            )}
            <dt>{b.type === 'TRANSFER' ? 'Received by' : 'Custodian'}</dt>
            <dd>
              <Person id={b.to} map={people} />
            </dd>
            {b.tool && (
              <>
                <dt>Tool</dt>
                <dd>
                  {b.tool.name} {b.tool.version}
                </dd>
              </>
            )}
            {b.parents.length > 0 && (
              <>
                <dt>Extracted from</dt>
                <dd className="mono">{b.parents.map((p) => p.eid).join(', ')}</dd>
              </>
            )}
            {Object.entries(b.meta)
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <div key={k} style={{ display: 'contents' }}>
                  <dt>{META_LABELS[k] ?? k}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
            <dt>Key period</dt>
            <dd>{b.period}</dd>
          </dl>
          <div className="spread" style={{ alignItems: 'flex-start' }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <h3 style={{ marginBottom: 8 }}>Sealed fingerprint</h3>
              <DigestView d={b.digest} />
            </div>
            <HashBarcode hex={b.digest.sha3_256} height={46} />
          </div>
          {b.prev && (
            <p className="small muted">
              Links to previous record <span className="hash">{b.prev.slice(0, 24)}…</span>
            </p>
          )}
          <button className="btn small ghost" style={{ width: 'fit-content' }} onClick={() => setShowRaw(!showRaw)}>
            {showRaw ? 'Hide' : 'Show'} the exact data that gets signed
          </button>
          {showRaw && <pre className="signbox">{JSON.stringify(b, null, 2)}</pre>}
        </section>

        <section className="card">
          <h2>Signatures</h2>
          <table>
            <tbody>
              {roles.map((role) => {
                const who = role === 'from' ? b.from : b.to;
                const done = draft.consents.some((c) => c.role === role);
                return (
                  <tr key={role}>
                    <td className="small muted">{role === 'from' ? 'Releasing' : b.type === 'TRANSFER' ? 'Receiving' : 'Custodian'}</td>
                    <td>
                      <Person id={who} map={people} />
                    </td>
                    <td>{done ? <span className="badge seal">ML-DSA-65 signed</span> : <span className="badge">pending</span>}</td>
                  </tr>
                );
              })}
              <tr>
                <td className="small muted">Committee</td>
                <td>
                  {meta?.t} of {meta?.n} attestors
                </td>
                <td>{draft.status === 'sealed' ? <span className="badge seal">sealed</span> : <span className="badge">after signatures</span>}</td>
              </tr>
            </tbody>
          </table>

          {(isCreatorTurn || isReceiverTurn) && !key && <div className="callout tape small">Unlock your signing key (top of the page) to sign.</div>}

          {isCreatorTurn && (
            <div className="stack">
              <p className="small muted">
                You sign with your ML-DSA-65 key in this browser.{' '}
                {draft.type === 'TRANSFER' ? 'The receiver must then verify the file and countersign.' : 'The committee then verifies and seals it.'}
              </p>
              <div className="row">
                <button className="btn primary" disabled={!key || !!busy} onClick={() => act('sign')}>
                  Sign {draft.type === 'TRANSFER' ? 'and release' : 'and submit'}
                </button>
                <button className="btn ghost" disabled={!!busy} onClick={decline}>
                  Cancel
                </button>
              </div>
            </div>
          )}

          {isReceiverTurn && (
            <div className="stack">
              <h3>Step 1 · Verify the evidence you received</h3>
              <p className="small muted">Your browser fingerprints the file locally. It must match the sealed fingerprint before you can accept custody.</p>
              <input type="file" aria-label="File you received" onChange={(e) => e.target.files?.[0] && hashFile(e.target.files[0], `your copy "${e.target.files[0].name}"`)} />
              <button className="btn small" style={{ width: 'fit-content' }} onClick={async () => hashFile(await api.blob(`/items/${draft.eid}/file`), 'the copy in the evidence store')}>
                Or verify the copy in the evidence store
              </button>
              {progress !== null && (
                <div className="progress">
                  <div style={{ width: `${Math.round(progress * 100)}%` }} />
                </div>
              )}
              {received && (
                <div className={`callout ${matches ? 'seal' : 'alert'}`}>
                  <div className="match">
                    <span style={{ color: matches ? 'var(--seal)' : 'var(--alert)' }}>{matches ? <IconCheck /> : <IconX />}</span>
                    <div>
                      <b>{matches ? 'Fingerprint matches' : 'Fingerprint does NOT match'}</b>
                      <p className="small">
                        {matches
                          ? `${received.source} is bit-for-bit the file that was sealed.`
                          : `${received.source} has SHA3-256 ${short(received.digest.sha3_256)}; sealed ${short(b.digest.sha3_256)}. Do not accept this handover.`}
                      </p>
                    </div>
                  </div>
                  {!matches && (
                    <div className="row" style={{ marginTop: 10, gap: 18 }}>
                      <div className="stack" style={{ gap: 4 }}>
                        <span className="small muted">Sealed</span>
                        <HashBarcode hex={b.digest.sha3_256} height={34} />
                      </div>
                      <div className="stack" style={{ gap: 4 }}>
                        <span className="small muted">Received</span>
                        <HashBarcode hex={received.digest.sha3_256} height={34} />
                      </div>
                    </div>
                  )}
                </div>
              )}
              <h3>Step 2 · Accept custody and countersign</h3>
              <div className="row">
                <button className="btn primary" disabled={!key || !matches || !!busy} onClick={() => act('accept')}>
                  Accept custody
                </button>
                <button className="btn danger" disabled={!!busy} onClick={decline}>
                  Refuse handover
                </button>
              </div>
            </div>
          )}

          {draft.status === 'awaiting_receiver' && !isReceiverTurn && (
            <div className="callout tape">
              Waiting for <Person id={draft.to} map={people} /> to verify the file and countersign.
            </div>
          )}
          {busy && <div className="callout">{busy}</div>}
          <ErrorBox error={error} />
        </section>
      </div>
    </div>
  );
}
