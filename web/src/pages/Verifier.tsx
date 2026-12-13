import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { api, type Report } from '../api';
import ReportView from '../components/ReportView';
import { BrandMark } from '../components/icons';
import { ErrorBox, saveJson } from '../components/ui';

export default function Verifier({ standalone = false }: { standalone?: boolean }) {
  const [bundle, setBundle] = useState<File | null>(null);
  const [evidence, setEvidence] = useState<File | null>(null);
  const [genesis, setGenesis] = useState<File | null>(null);
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!bundle) return;
    setBusy(true);
    setError(null);
    setReport(null);
    try {
      const fd = new FormData();
      fd.append('bundle', bundle);
      if (evidence) fd.append('evidence', evidence);
      if (genesis) fd.append('genesis_file', genesis);
      setReport(await api.form<Report>('/verify', fd));
    } catch (err) {
      setError(err);
    }
    setBusy(false);
  };

  const getGenesis = async () => {
    try {
      saveJson('forenseal-genesis.json', await api.get('/genesis'));
    } catch (e) {
      setError(e);
    }
  };

  const body = (
    <div className="page">
      <div className="page-head">
        <div>
          {standalone && (
            <div className="brand" style={{ padding: 0, marginBottom: 12 }}>
              <BrandMark />
              <div>
                <b>FORENSEAL</b>
                <span>Court verifier</span>
              </div>
            </div>
          )}
          <span className="eyebrow">For courts and opposing experts</span>
          <h1>Verify a custody bundle</h1>
          <p>
            Checks every seal, signature and link in the bundle against the published genesis key and, if supplied, the evidence file itself. Nothing held by
            this server is trusted. The same check runs fully offline with <code>bash scripts/verify.sh</code>.
          </p>
        </div>
        {standalone && (
          <Link className="btn" to="/">
            Sign in
          </Link>
        )}
      </div>
      <form className="card" onSubmit={submit}>
        <div className="form-grid">
          <div className="field">
            <label htmlFor="bundle">Custody bundle (.json)</label>
            <div className="dropzone">
              <input id="bundle" type="file" accept="application/json,.json" required onChange={(e) => setBundle(e.target.files?.[0] ?? null)} />
            </div>
          </div>
          <div className="field">
            <label htmlFor="evidence">Evidence file (optional)</label>
            <div className="dropzone">
              <input id="evidence" type="file" onChange={(e) => setEvidence(e.target.files?.[0] ?? null)} />
            </div>
            <span className="hint">Change a single byte of it and the check fails.</span>
          </div>
          <div className="field">
            <label htmlFor="genesis">Genesis file (optional)</label>
            <div className="dropzone">
              <input id="genesis" type="file" accept="application/json,.json" onChange={(e) => setGenesis(e.target.files?.[0] ?? null)} />
            </div>
            <span className="hint">
              Default: this system's published genesis.{' '}
              <button type="button" className="btn small ghost" onClick={getGenesis}>
                Download it
              </button>
            </span>
          </div>
        </div>
        <ErrorBox error={error} />
        <button className="btn primary" disabled={!bundle || busy} style={{ width: 'fit-content' }}>
          {busy ? 'Verifying…' : 'Verify'}
        </button>
      </form>
      {report && <ReportView report={report} />}
    </div>
  );
  return standalone ? <div className="main">{body}</div> : body;
}
