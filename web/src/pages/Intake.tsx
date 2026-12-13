import { useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { api, type Draft, type Meta } from '../api';
import { EvidenceIcon, IconFingerprint } from '../components/icons';
import { ErrorBox, fmtSize } from '../components/ui';
import { digestBlob, sameDigest, type Digest } from '../lib/hash';
import { canRegister } from '../lib/roles';
import { useAuth } from '../App';

export default function Intake() {
  const nav = useNavigate();
  const { user } = useAuth();
  const [meta, setMeta] = useState<Meta | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [local, setLocal] = useState<Digest | null>(null);
  const [form, setForm] = useState({ title: '', case_id: '', evidence_type: 'Mobile phone', location: '', seal_no: '', acquisition_tool: '', description: '' });
  const [progress, setProgress] = useState<number | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    api.get<Meta>('/meta').then(setMeta).catch(setError);
  }, []);

  const pick = async (f: File | null) => {
    setFile(f);
    setLocal(null);
    if (!f) return;
    setProgress(0);
    setLocal(await digestBlob(f, setProgress));
    setProgress(null);
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!file || !local) return;
    setError(null);
    try {
      setBusy('Uploading to the evidence store…');
      const fd = new FormData();
      fd.append('file', file);
      Object.entries(form).forEach(([k, v]) => fd.append(k, v));
      const draft = await api.form<Draft>('/items/intake', fd);
      if (!sameDigest(local, draft.body.digest)) throw new Error('The server computed a different fingerprint than your browser. The upload was corrupted; not continuing.');
      nav(`/drafts/${draft.id}`);
    } catch (err) {
      setError(err);
      setBusy('');
    }
  };

  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });
  if (!canRegister(user)) {
    return (
      <div className="page">
        <div className="callout tape">
          <b>Your role ({user?.role}) does not register new evidence.</b> Seizing officers and forensic analysts register evidence; you can verify
          and review it from your desk.
        </div>
      </div>
    );
  }

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <span className="eyebrow">Evidence intake</span>
          <h1>Register seized evidence</h1>
          <p>The file is fingerprinted in your browser first (SHA3-256 and SHA-256). That fingerprint is sealed; any later change to the file will be detected.</p>
        </div>
      </div>
      <form className="card" onSubmit={submit}>
        <h2>1 · Evidence file</h2>
        <div className="dropzone">
          <input id="file" type="file" required aria-label="Evidence file" onChange={(e) => pick(e.target.files?.[0] ?? null)} />
          {file && (
            <span className="small muted">
              {file.name} · {fmtSize(file.size)}
            </span>
          )}
          {progress !== null && (
            <>
              <span className="small">Fingerprinting… {Math.round(progress * 100)}%</span>
              <div className="progress">
                <div style={{ width: `${Math.round(progress * 100)}%` }} />
              </div>
            </>
          )}
          {local && (
            <div className="match">
              <span style={{ color: 'var(--seal)', width: 26, height: 26, display: 'inline-flex' }}>
                <IconFingerprint />
              </span>
              <div className="stack" style={{ gap: 2 }}>
                <span className="small muted">SHA3-256</span>
                <span className="hash">{local.sha3_256}</span>
                <span className="small muted">SHA-256</span>
                <span className="hash">{local.sha256}</span>
              </div>
            </div>
          )}
        </div>

        <h2>2 · Seizure details</h2>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="title">Item description</label>
            <input id="title" type="text" required placeholder="Suspect's phone, full file-system extraction" value={form.title} onChange={set('title')} />
          </div>
          <div className="field">
            <label htmlFor="type">Evidence type</label>
            <div className="row" style={{ flexWrap: 'nowrap' }}>
              <span style={{ width: 22, height: 22, color: 'var(--tape)', display: 'inline-flex', flex: 'none' }}>
                <EvidenceIcon type={form.evidence_type} />
              </span>
              <select id="type" value={form.evidence_type} onChange={set('evidence_type')}>
                {(meta?.evidence_types ?? []).map((t) => (
                  <option key={t}>{t}</option>
                ))}
              </select>
            </div>
          </div>
          <div className="field">
            <label htmlFor="case">Case / FIR number</label>
            <input id="case" type="text" placeholder="FIR 114/2026" value={form.case_id} onChange={set('case_id')} />
          </div>
          <div className="field">
            <label htmlFor="loc">Seized at</label>
            <input id="loc" type="text" placeholder="Sadar, Nagpur" value={form.location} onChange={set('location')} />
          </div>
          <div className="field">
            <label htmlFor="seal">Physical seal / bag number</label>
            <input id="seal" type="text" placeholder="NGP-SB-00231" value={form.seal_no} onChange={set('seal_no')} />
          </div>
          <div className="field">
            <label htmlFor="tool">Acquisition tool</label>
            <input id="tool" type="text" placeholder="FTK Imager 4.7, write-blocker T8u" value={form.acquisition_tool} onChange={set('acquisition_tool')} />
          </div>
        </div>
        <div className="field">
          <label htmlFor="desc">Notes</label>
          <textarea id="desc" value={form.description} onChange={set('description')} placeholder="Condition when seized, who was present, how it was imaged" />
        </div>
        {busy && <div className="callout">{busy}</div>}
        <ErrorBox error={error} />
        <div className="row">
          <button className="btn primary" disabled={!file || !local || !!busy}>
            Continue to signing
          </button>
          <span className="muted small">Next you review exactly what you sign.</span>
        </div>
      </form>
    </div>
  );
}
