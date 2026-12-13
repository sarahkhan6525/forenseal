import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { api, type AccessEntry, type Draft, type ItemDetail, type Meta, type Report } from '../api';
import { useAuth } from '../App';
import ReportView from '../components/ReportView';
import { EvidenceTag, SealStamp } from '../components/forensic';
import { IconDownload, IconEye, IconExtract, IconHandover, IconLink, IconPrint, IconScale, IconStego } from '../components/icons';
import { CustodyMarkInfo, MarkedCopyForm, StegoCheck } from '../components/StegoPanel';
import { ErrorBox, Person, TypeBadge, fmtSize, fmtTime, saveJson, useHandlers } from '../components/ui';
import { digestBlob, sameDigest } from '../lib/hash';
import { canExtract, isImageName } from '../lib/roles';

export default function ItemPage() {
  const { eid } = useParams();
  const { user } = useAuth();
  const nav = useNavigate();
  const people = useHandlers();
  const [item, setItem] = useState<ItemDetail | null>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  const [access, setAccess] = useState<AccessEntry[]>([]);
  const [error, setError] = useState<unknown>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [mode, setMode] = useState<'none' | 'transfer' | 'derive' | 'mark'>('none');
  const [stegoOpen, setStegoOpen] = useState(false);
  const [busy, setBusy] = useState('');
  const [transfer, setTransfer] = useState({ to: '', purpose: '' });
  const [derive, setDerive] = useState({ title: '', tool_name: '', tool_version: '', description: '', extra_parents: '' });
  const [dfile, setDfile] = useState<File | null>(null);

  const [params] = useSearchParams();
  const loadAccess = () => api.get<AccessEntry[]>(`/items/${eid}/access`).then(setAccess).catch(() => {});
  useEffect(() => {
    setItem(null);
    setReport(null);
    setMode('none');
    setStegoOpen(false);
    api.get<ItemDetail>(`/items/${eid}`).then(setItem).catch(setError);
    api.get<Meta>('/meta').then(setMeta).catch(() => {});
    loadAccess();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [eid]);

  useEffect(() => {
    const d = params.get('do');
    if (!item) return;
    if (d === 'transfer' && item.holder === user!.username) setMode('transfer');
    if (d === 'derive' && item.holder === user!.username && canExtract(user)) setMode('derive');
    if (d === 'verify' && !report) verifyNow();
    if (d === 'stego') setStegoOpen(true);
    if (d === 'mark' && item.holder === user!.username && canExtract(user)) setMode('mark');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [item?.eid]);

  async function verifyNow() {
    if (!item) return;
    setBusy('Verifying the full chain…');
    setError(null);
    try {
      setReport(await api.get<Report>(`/items/${item.eid}/verify`));
    } catch (e) {
      setError(e);
    }
    setBusy('');
  }

  if (!item) return <div className="page">{error ? <ErrorBox error={error} /> : <div className="empty">Loading…</div>}</div>;
  const holder = item.holder === user!.username;
  const im = item.intake_meta ?? {};
  const n = meta?.n ?? 4;

  const downloadBundle = async () => {
    try {
      saveJson(`forenseal-${item.eid}-custody-bundle.json`, await api.get(`/items/${item.eid}/bundle`));
      loadAccess();
    } catch (e) {
      setError(e);
    }
  };

  const downloadFile = async () => {
    try {
      const blob = await api.blob(`/items/${item.eid}/file`);
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = item.file_name || `${item.eid}.bin`;
      a.click();
      URL.revokeObjectURL(a.href);
      loadAccess();
    } catch (e) {
      setError(e);
    }
  };

  const startTransfer = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const d = await api.post<Draft>(`/items/${item.eid}/transfer`, transfer);
      nav(`/drafts/${d.id}`);
    } catch (err) {
      setError(err);
    }
  };

  const startDerive = async (e: FormEvent) => {
    e.preventDefault();
    if (!dfile) return;
    setError(null);
    try {
      setBusy('Fingerprinting the extracted file…');
      const local = await digestBlob(dfile);
      const fd = new FormData();
      fd.append('file', dfile);
      Object.entries(derive).forEach(([k, v]) => fd.append(k, v));
      setBusy('Uploading…');
      const d = await api.form<Draft>(`/items/${item.eid}/derive`, fd);
      if (!sameDigest(local, d.body.digest)) throw new Error('Upload was corrupted (fingerprints differ).');
      nav(`/drafts/${d.id}`);
    } catch (err) {
      setError(err);
      setBusy('');
    }
  };

  return (
    <div className="page">
      <EvidenceTag
        eid={item.eid}
        title={item.title}
        type={item.evidence_type}
        digest={item.digest}
        fields={[
          ['Case / FIR', item.case_id],
          ['Current custodian', <Person key="h" id={item.holder} map={people} />],
          ['Seized at', im.location],
          ['Seal / bag no.', im.seal_no],
          ['Acquired with', im.acquisition_tool],
          ['File', `${item.file_name} · ${fmtSize(item.digest.size)}`],
        ]}
        extra={
          <div className="row" style={{ marginTop: 14 }}>
            {holder && (
              <>
                <button className="btn primary" onClick={() => setMode(mode === 'transfer' ? 'none' : 'transfer')}>
                  <IconHandover /> Hand over
                </button>
                {canExtract(user) && (
                  <button className="btn" onClick={() => setMode(mode === 'derive' ? 'none' : 'derive')}>
                    <IconExtract /> Record extraction
                  </button>
                )}
                {canExtract(user) && isImageName(item.file_name) && item.chain[0]?.tool?.name !== 'Forenseal custody mark' && (
                  <button className="btn" onClick={() => setMode(mode === 'mark' ? 'none' : 'mark')}>
                    <IconStego /> Issue marked copy
                  </button>
                )}
              </>
            )}
            <button className="btn" onClick={verifyNow} disabled={!!busy}>
              <IconScale /> Verify chain
            </button>
            <button className={`btn${stegoOpen ? ' on-tape' : ''}`} onClick={() => setStegoOpen(!stegoOpen)} aria-pressed={stegoOpen}>
              <IconStego /> Check for hidden data
            </button>
            <Link className="btn" to={`/items/${item.eid}/report`}>
              <IconPrint /> Custody report
            </Link>
          </div>
        }
      />
      <ErrorBox error={error} />
      {busy && <div className="callout">{busy}</div>}

      {mode === 'transfer' && (
        <form className="card" onSubmit={startTransfer}>
          <h2>Hand over custody</h2>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="to">Receiving person</label>
              <select id="to" required value={transfer.to} onChange={(e) => setTransfer({ ...transfer, to: e.target.value })}>
                <option value="">Choose a person</option>
                {Object.values(people)
                  .filter((p) => p.username !== user!.username)
                  .map((p) => (
                    <option key={p.username} value={p.username}>
                      {p.name} ({p.role})
                    </option>
                  ))}
              </select>
            </div>
            <div className="field">
              <label htmlFor="purpose">Purpose</label>
              <input id="purpose" type="text" placeholder="Examination, storage, court submission" value={transfer.purpose} onChange={(e) => setTransfer({ ...transfer, purpose: e.target.value })} />
            </div>
          </div>
          <div className="row">
            <button className="btn primary">Continue to signing</button>
            <span className="muted small">The receiver must verify the file and countersign before the committee seals the handover.</span>
          </div>
        </form>
      )}

      {mode === 'derive' && (
        <form className="card" onSubmit={startDerive}>
          <h2>Record a file extracted from this item</h2>
          <div className="dropzone">
            <input id="dfile" type="file" required aria-label="Extracted file" onChange={(e) => setDfile(e.target.files?.[0] ?? null)} />
          </div>
          <div className="form-grid">
            <div className="field">
              <label htmlFor="dtitle">Description</label>
              <input id="dtitle" type="text" required placeholder="WhatsApp msgstore.db" value={derive.title} onChange={(e) => setDerive({ ...derive, title: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="tool">Tool</label>
              <input id="tool" type="text" required placeholder="Autopsy" value={derive.tool_name} onChange={(e) => setDerive({ ...derive, tool_name: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="ver">Tool version</label>
              <input id="ver" type="text" required placeholder="4.21.0" value={derive.tool_version} onChange={(e) => setDerive({ ...derive, tool_version: e.target.value })} />
            </div>
            <div className="field">
              <label htmlFor="extra">Also derived from (optional)</label>
              <input id="extra" type="text" placeholder="EV-…, EV-…" value={derive.extra_parents} onChange={(e) => setDerive({ ...derive, extra_parents: e.target.value })} />
            </div>
          </div>
          <div className="field">
            <label htmlFor="ddesc">Notes</label>
            <textarea id="ddesc" value={derive.description} onChange={(e) => setDerive({ ...derive, description: e.target.value })} />
          </div>
          <button className="btn primary" disabled={!dfile || !!busy} style={{ width: 'fit-content' }}>
            Continue to signing
          </button>
        </form>
      )}

      {mode === 'mark' && <MarkedCopyForm item={item} user={user!} people={people} />}
      {stegoOpen && <StegoCheck item={item} user={user!} people={people} />}

      {report && (
        <section className="card">
          <div className="card-head">
            <h2>Verification</h2>
            <button className="btn small ghost" onClick={() => setReport(null)}>
              Close
            </button>
          </div>
          <ReportView report={report} />
        </section>
      )}

      <div className="cols-2">
        <section className="card">
          <div className="card-head">
            <h2>Chain of custody</h2>
            <span className="muted small">{item.chain.length} sealed record(s)</span>
          </div>
          <ol className="chain">
            {item.chain.map((c, i) => (
              <li key={c.log_index}>
                <div className="chain-no">{String(c.seq + 1).padStart(2, '0')}</div>
                <div className="chain-card">
                  <div className="stack" style={{ gap: 6, minWidth: 0 }}>
                    <div className="row">
                      <TypeBadge type={c.type} />
                      <span className="small muted">{fmtTime(c.time)}</span>
                    </div>
                    <div className="who">
                      {c.type === 'TRANSFER' ? (
                        <>
                          <Person id={c.from} map={people} /> → <Person id={c.to} map={people} />
                          {c.meta.purpose && <div className="muted small">Purpose: {c.meta.purpose}</div>}
                        </>
                      ) : c.type === 'DERIVE' && c.tool?.name === 'Forenseal custody mark' ? (
                        <>
                          Marked working copy issued by <Person id={c.to} map={people} /> to <Person id={c.meta.issued_to} map={people} />
                          <div className="small">
                            copy of{' '}
                            <Link to={`/items/${c.parents[0]}`} className="mono">
                              {c.parents[0]}
                            </Link>{' '}
                            · release <span className="mono">{c.meta.release_id}</span>
                          </div>
                        </>
                      ) : c.type === 'DERIVE' ? (
                        <>
                          Extracted by <Person id={c.to} map={people} /> with {c.tool?.name} {c.tool?.version}
                          <div className="small">
                            from{' '}
                            {c.parents.map((p) => (
                              <Link key={p} to={`/items/${p}`} className="mono">
                                {p}{' '}
                              </Link>
                            ))}
                          </div>
                        </>
                      ) : (
                        <>
                          Seized and registered by <Person id={c.to} map={people} />
                          {c.meta.location && <div className="muted small">at {c.meta.location}</div>}
                        </>
                      )}
                    </div>
                    <div className="chain-link">
                      <IconLink /> record <span className="hash">{c.event_hash.slice(0, 16)}…</span>
                      {i > 0 && (
                        <>
                          ← links to <span className="hash">{item.chain[i - 1].event_hash.slice(0, 10)}…</span>
                        </>
                      )}
                    </div>
                    <span className="small muted">
                      Sealed by {c.signers.map((s) => meta?.attestors[s]?.name ?? `A${s}`).join(', ')}
                    </span>
                  </div>
                  <SealStamp signers={c.signers} n={n} period={c.period} />
                </div>
              </li>
            ))}
          </ol>
        </section>

        <div className="stack" style={{ gap: 16 }}>
          <CustodyMarkInfo item={item} people={people} />
          <section className="card">
            <h2>Hash values</h2>
            <dl className="kv">
              <dt>SHA3-256</dt>
              <dd className="hash">{item.digest.sha3_256}</dd>
              <dt>SHA-256</dt>
              <dd className="hash">{item.digest.sha256}</dd>
              <dt>SHA-1</dt>
              <dd className="hash muted">{item.legacy.sha1 || '—'}</dd>
              <dt>MD5</dt>
              <dd className="hash muted">{item.legacy.md5 || '—'}</dd>
              <dt>Size</dt>
              <dd className="num">{item.digest.size.toLocaleString()} bytes</dd>
            </dl>
            <span className="small muted">SHA3-256 and SHA-256 are sealed. MD5 and SHA-1 are listed only for legal forms that ask for them.</span>
            <div className="row">
              <button className="btn small" onClick={downloadBundle}>
                <IconDownload /> Custody bundle
              </button>
              <button className="btn small" onClick={downloadFile}>
                <IconDownload /> Evidence file
              </button>
            </div>
          </section>

          {(item.parents.length > 0 || item.children.length > 0) && (
            <section className="card">
              <h2>Derivation tree</h2>
              {item.parents.map((p) => (
                <Link key={p} to={`/items/${p}`} className="mono small">
                  ↑ extracted from {p}
                </Link>
              ))}
              <span className="mono small" style={{ color: 'var(--tape)' }}>
                ● {item.eid} (this item)
              </span>
              {item.children.map((c) => (
                <Link key={c} to={`/items/${c}`} className="mono small" style={{ paddingLeft: 14 }}>
                  ↳ {c}
                </Link>
              ))}
            </section>
          )}

          <section className="card">
            <div className="card-head">
              <h2>Access log</h2>
              <span style={{ width: 16, height: 16, display: 'inline-flex', color: 'var(--muted)' }}>
                <IconEye />
              </span>
            </div>
            {access.length === 0 ? (
              <span className="small muted">No downloads or exports yet.</span>
            ) : (
              <div className="stack small" style={{ gap: 6 }}>
                {access.slice(0, 10).map((a, i) => (
                  <div key={i} className="spread">
                    <span>
                      <Person id={a.username} map={people} /> · {a.action}
                    </span>
                    <span className="muted">{fmtTime(a.created)}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
