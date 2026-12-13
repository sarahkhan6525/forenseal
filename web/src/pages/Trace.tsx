// Trace a copy: read the encrypted custody mark from an image and show which
// sealed release it came from, who issued it and to whom.
import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { api, type Meta, type TraceResult } from '../api';
import { SealStamp } from '../components/forensic';
import { IconCheck, IconTrace, IconX } from '../components/icons';
import { ErrorBox, fmtSize, fmtTime } from '../components/ui';

export default function Trace() {
  const [file, setFile] = useState<File | null>(null);
  const [preview, setPreview] = useState<string | null>(null);
  const [res, setRes] = useState<TraceResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [meta, setMeta] = useState<Meta | null>(null);
  useEffect(() => {
    api.get<Meta>('/meta').then(setMeta).catch(() => {});
  }, []);
  useEffect(() => {
    if (!file) return setPreview(null);
    const u = URL.createObjectURL(file);
    setPreview(u);
    return () => URL.revokeObjectURL(u);
  }, [file]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setBusy(true);
    setError(null);
    setRes(null);
    try {
      const fd = new FormData();
      fd.append('file', file);
      setRes(await api.form<TraceResult>('/stego/trace', fd));
    } catch (err) {
      setError(err);
    }
    setBusy(false);
  };

  const name = (u?: string) => (u && res?.people?.[u] ? `${res.people[u]!.name} (${res.people[u]!.role})` : u ?? '—');
  const r = res?.release;
  const ok = !!(res?.found && r && r.identical);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <span className="eyebrow">Steganography</span>
          <h1>Trace a copy</h1>
          <p>
            Found an evidence image somewhere it should not be? Forenseal reads the invisible, encrypted custody mark
            hidden in its pixels and tells you which sealed release it came from, who issued it and to whom.
          </p>
        </div>
      </div>

      <form className="card" onSubmit={submit}>
        <div className="stego-grid">
          <div className="stack">
            <div className="dropzone">
              <input type="file" accept="image/*" required aria-label="Image to trace" onChange={(e) => { setFile(e.target.files?.[0] ?? null); setRes(null); }} />
              {file && (
                <span className="small muted">
                  {file.name} · {fmtSize(file.size)}
                </span>
              )}
            </div>
            <button className="btn primary" disabled={!file || busy} style={{ width: 'fit-content' }}>
              <IconTrace /> {busy ? 'Reading the mark…' : 'Trace this copy'}
            </button>
            <span className="small muted">
              The mark is read with this lab's secret key. Only working copies issued through Forenseal carry one. A copy
              that was re-saved as JPEG, resized or screenshotted loses it.
            </span>
          </div>
          {preview && <img src={preview} alt="Image being traced" className="trace-preview" />}
        </div>
      </form>
      <ErrorBox error={error} />

      {res && (
        <section className="certificate">
          <div className={`certificate-head ${ok ? 'pass' : res.found && r ? '' : 'fail'}`} style={res.found && r && !r.identical ? { background: 'var(--tape-soft)' } : undefined}>
            <span className="match" style={{ color: ok ? 'var(--seal)' : res.found && r ? 'var(--tape)' : 'var(--alert)' }}>
              {ok ? <IconCheck /> : <IconX />}
            </span>
            <div style={{ flex: 1 }}>
              <h2>{!res.found ? 'No custody mark' : !r ? 'Mark without a sealed release' : r.identical ? 'Traced to a sealed release' : 'Traced, but the copy was changed'}</h2>
              <p className="small">{res.message}</p>
            </div>
            {r && <SealStamp signers={r.signers} n={meta?.n ?? 4} period={r.period} />}
          </div>
          {res.mark && (
            <div className="checks">
              <div className="check">
                <b>Custody mark</b>
                <dl className="kv">
                  <dt>Release no.</dt>
                  <dd className="mono">{res.mark.release_id}</dd>
                  <dt>Issued to</dt>
                  <dd>
                    <b>{name(res.mark.issued_to)}</b>
                  </dd>
                  <dt>Issued by</dt>
                  <dd>{name(res.mark.issued_by)}</dd>
                  <dt>Issued at</dt>
                  <dd>{fmtTime(res.mark.issued_at)}</dd>
                  <dt>Read quality</dt>
                  <dd>{res.mark.uncertain_bits === 0 ? 'every bit read cleanly' : `${res.mark.uncertain_bits} bit(s) recovered by majority vote`}</dd>
                </dl>
              </div>
              {r && (
                <div className="check">
                  <b>Sealed release</b>
                  <dl className="kv">
                    <dt>Original evidence</dt>
                    <dd>
                      <Link to={`/items/${r.source_eid}`} className="mono">
                        {r.source_eid}
                      </Link>
                    </dd>
                    <dt>Issued copy</dt>
                    <dd>
                      <Link to={`/items/${r.copy_eid}`} className="mono">
                        {r.copy_eid}
                      </Link>{' '}
                      · log record #{r.log_index} · key period {r.period}
                    </dd>
                    {r.purpose && (
                      <>
                        <dt>Purpose</dt>
                        <dd>{r.purpose}</dd>
                      </>
                    )}
                    <dt>Chain check</dt>
                    <dd>{r.verdict === 'pass' ? <span className="badge seal">verified</span> : <span className="badge alert">failed</span>}</dd>
                    <dt>This file</dt>
                    <dd>
                      {r.identical ? (
                        <span className="badge seal">bit-for-bit the issued copy</span>
                      ) : (
                        <span className="badge tape">differs from the issued copy</span>
                      )}
                    </dd>
                    <dt>SHA-256 found</dt>
                    <dd className="hash">{res.sha256}</dd>
                    {!r.identical && (
                      <>
                        <dt>SHA-256 issued</dt>
                        <dd className="hash">{r.issued_sha256}</dd>
                      </>
                    )}
                  </dl>
                </div>
              )}
            </div>
          )}
        </section>
      )}
    </div>
  );
}
