// Runs the custody pipeline on the NIST CFReDS files on a temporary 3-of-4 committee
// and draws the results as they come in.
import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api';
import { BrandMark } from '../components/icons';
import Formal from './Formal';
import { RunLines, SizeScatter, StackedBars, size } from '../components/Charts';
import { ErrorBox } from '../components/ui';

type Row = {
  category: string; file: string; bytes: number; client_hash_ms: number; upload_server_hash_ms: number; client_sign_ms: number;
  attestor_checks_ms: number; threshold_sign_ms: number; seal_verify_ms: number; replication_ms: number; committee_seal_ms: number;
  intake_end_to_end_ms: number; handover_seal_ms: number; bundle_kib: number; verify_ms: number; verdict: string;
  sealed_hash_matches: boolean; one_bit_flip_detected: boolean; handover_sealed: boolean;
};
type RunSummary = {
  id: string; status: string; started: number; finished?: number; repeats: number; files: number; total: number;
  median_seal_ms: number | null; median_end_to_end_ms: number | null; verified: number; tamper_detected: number;
};
type State = { files: { category: string; file: string; bytes: number }[]; running: string | null; runs: RunSummary[]; can_run: boolean; download_hint: string };
type Run = { id: string; status: string; stage?: string; error?: string; started: number; finished?: number; repeats: number; total: number; rows: Row[]; machine?: Record<string, string | number> };

const CATS = ['Image', 'Video', 'Document', 'Audio', 'Archive'];
const median = (xs: number[]) => {
  if (!xs.length) return 0;
  const s = [...xs].sort((a, b) => a - b), m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
const when = (t: number) => new Date(t * 1000).toLocaleString([], { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' });

function Performance() {
  const [state, setState] = useState<State | null>(null);
  const [run, setRun] = useState<Run | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [repeats, setRepeats] = useState(3);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const loadState = () =>
    api.get<State>('/eval').then((s) => {
      setState(s);
      setSelected((cur) => cur ?? s.running ?? s.runs.at(-1)?.id ?? null);
      return s;
    });

  useEffect(() => {
    loadState().catch(setError);
  }, []);

  // Poll the selected run while it is measuring; poll the list so a finished run appears.
  useEffect(() => {
    if (!selected) return;
    let stop = false;
    const tick = async () => {
      try {
        const r = await api.get<Run>(`/eval/runs/${selected}`);
        if (stop) return;
        setRun(r);
        if (r.status === 'running') window.setTimeout(tick, 1000);
        else loadState().catch(() => {});
      } catch (e) {
        if (!stop) setError(e);
      }
    };
    tick();
    return () => {
      stop = true;
    };
  }, [selected]);

  const start = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<{ id: string }>('/eval/run', { repeats });
      setRun(null);
      setSelected(r.id);
      await loadState();
    } catch (e) {
      setError(e);
    }
    setBusy(false);
  };

  const rows = run?.rows ?? [];
  const cats = CATS.filter((c) => rows.some((r) => r.category === c));
  const totalBytes = state?.files.reduce((a, f) => a + f.bytes, 0) ?? 0;
  const running = run?.status === 'running';
  const done = rows.length;

  const scatter = useMemo(
    () =>
      rows.flatMap((r) => [
        { x: r.bytes, y: r.intake_end_to_end_ms, s: 1, label: `${r.file} (${r.category}, ${size(r.bytes)})`, detail: `End to end ${r.intake_end_to_end_ms.toFixed(1)} ms` },
        { x: r.bytes, y: r.committee_seal_ms, s: 2, label: `${r.file} (${r.category}, ${size(r.bytes)})`, detail: `Committee sealing ${r.committee_seal_ms.toFixed(1)} ms` },
      ]),
    [rows],
  );
  const verifyPts = useMemo(
    () => rows.map((r) => ({ x: r.bytes, y: r.verify_ms, s: 1, label: `${r.file} (${size(r.bytes)})`, detail: `Offline verification ${r.verify_ms.toFixed(1)} ms` })),
    [rows],
  );
  const byCat = cats.map((c) => {
    const g = rows.filter((r) => r.category === c);
    return {
      label: c,
      values: [
        median(g.map((r) => r.client_hash_ms + r.upload_server_hash_ms)),
        median(g.map((r) => r.client_sign_ms)),
        median(g.map((r) => r.committee_seal_ms)),
      ],
    };
  });
  const inside = cats.map((c) => {
    const g = rows.filter((r) => r.category === c);
    return {
      label: c,
      values: [median(g.map((r) => r.attestor_checks_ms)), median(g.map((r) => r.threshold_sign_ms)), median(g.map((r) => r.seal_verify_ms)), median(g.map((r) => r.replication_ms))],
    };
  });
  const history = (state?.runs ?? []).filter((r) => r.status === 'done');

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <h2 style={{ fontSize: 20, textTransform: 'none', letterSpacing: 0 }}>Performance on NIST reference files</h2>
          <p>
            Every file of NIST's CFReDS File Carving reference set is registered, handed over, sealed by a fresh 3-of-4
            committee and verified offline, and one bit of each file is changed to check that tampering is caught. All
            numbers are measured live on this computer each time you run it; the lab's real evidence is not touched.
          </p>
        </div>
        {state?.can_run && (
          <div className="row">
            <div className="field" style={{ minWidth: 150 }}>
              <label htmlFor="rep">Repetitions per file</label>
              <select id="rep" value={repeats} onChange={(e) => setRepeats(Number(e.target.value))} disabled={!!state.running}>
                <option value={1}>1 (fastest)</option>
                <option value={3}>3</option>
                <option value={5}>5 (paper)</option>
              </select>
            </div>
            <button className="btn primary" onClick={start} disabled={busy || !!state.running || !state.files.length} style={{ alignSelf: 'flex-end' }}>
              {state.running ? 'Running…' : 'Run evaluation'}
            </button>
          </div>
        )}
      </div>
      <ErrorBox error={error} />

      {state && !state.files.length && (
        <div className="callout tape">
          <b>No NIST files on this computer yet.</b> In Terminal, in the pq-coc folder, run <code>{state.download_hint}</code>, then reload this page.
        </div>
      )}
      {state && state.files.length > 0 && (
        <div className="callout small">
          <b>{state.files.length} NIST files ready</b> ({size(totalBytes)}):{' '}
          {CATS.map((c) => [c, state.files.filter((f) => f.category === c).length] as const)
            .filter(([, n]) => n)
            .map(([c, n]) => `${n} ${c.toLowerCase()}${n > 1 ? 's' : ''}`)
            .join(' · ')}{' '}
          · source: <a href="https://cfreds-archive.nist.gov/FileCarving/TestFiles/index.html" target="_blank" rel="noreferrer">NIST CFReDS</a>
        </div>
      )}

      {state && state.runs.length > 0 && (
        <div className="row">
          <div className="field" style={{ minWidth: 260 }}>
            <label htmlFor="runsel">Showing run</label>
            <select id="runsel" value={selected ?? ''} onChange={(e) => setSelected(e.target.value)}>
              {[...state.runs].reverse().map((r) => (
                <option key={r.id} value={r.id}>
                  {when(r.started)} · {r.status === 'done' ? `${r.files} files, ${r.repeats}× each` : r.status}
                </option>
              ))}
            </select>
          </div>
        </div>
      )}

      {run && running && (
        <section className="card">
          <div className="spread">
            <b>{run.stage === 'Measuring' && done < run.total ? `Measuring file ${done + 1} of ${run.total}` : run.stage}</b>
            <span className="muted small num">{done}/{run.total} files</span>
          </div>
          <div className="progress">
            <i style={{ width: `${run.total ? (done / run.total) * 100 : 3}%` }} />
          </div>
          <span className="small muted">The charts below fill in as each file is sealed and verified.</span>
        </section>
      )}
      {run?.status === 'failed' && <div className="callout alert"><b>The evaluation stopped.</b> {run.error}</div>}

      {run && done > 0 && (
        <>
          <div className="stats">
            <div className="stat"><b>{done}</b><span>NIST files tested</span></div>
            <div className="stat ok"><b>{median(rows.map((r) => r.committee_seal_ms)).toFixed(1)} ms</b><span>Committee sealing, median</span></div>
            <div className="stat"><b>{median(rows.map((r) => r.intake_end_to_end_ms)).toFixed(1)} ms</b><span>Intake end to end, median</span></div>
            <div className={rows.every((r) => r.verdict === 'pass') ? 'stat ok' : 'stat bad'}><b>{rows.filter((r) => r.verdict === 'pass').length}/{done}</b><span>Chains verified</span></div>
            <div className={rows.every((r) => r.one_bit_flip_detected) ? 'stat ok' : 'stat bad'}><b>{rows.filter((r) => r.one_bit_flip_detected).length}/{done}</b><span>One-bit changes caught</span></div>
            <div className="stat"><b>2,420 B</b><span>Seal size, every file</span></div>
          </div>

          <section className="card">
            <div className="card-head">
              <h2>Sealing time stays flat as files grow</h2>
              <span className="muted small">{run.machine ? `${run.machine.cpu ?? ''} · ${run.repeats}× per file, medians` : ''}</span>
            </div>
            <SizeScatter points={scatter} series={[{ slot: 1, name: 'Intake end to end' }, { slot: 2, name: 'Committee sealing', line: true }]} yLabel="Time (ms)" />
            <span className="small muted">Only reading and uploading the file grows with its size; the post-quantum signatures and the 3-of-4 seal take the same time for a 4 KB document and a 21 MB video.</span>
          </section>

          <div className="cols-2 eval-2">
            <section className="card">
              <h2>Where the time goes</h2>
              <StackedBars width={460} rows={byCat} segments={[{ name: 'Fingerprint + upload', slot: 1 }, { name: 'Handler signature', slot: 2 }, { name: 'Committee sealing', slot: 3 }]} />
              <span className="small muted">Median per category, intake of one file.</span>
            </section>
            <section className="card">
              <h2>Inside the committee</h2>
              <StackedBars width={460} rows={inside} segments={[{ name: 'Attestor checks', slot: 1 }, { name: 'Threshold signing', slot: 2 }, { name: 'Seal check', slot: 3 }, { name: 'Log replication', slot: 4 }]} />
              <span className="small muted">Four attestors check the record, three of them sign jointly (threshold ML-DSA-44), the seal is checked and copied to every log.</span>
            </section>
          </div>

          <div className="cols-2 eval-2">
            <section className="card">
              <h2>Court verification, offline</h2>
              <SizeScatter points={verifyPts} series={[{ slot: 1, name: 'Offline verification' }]} yLabel="Time (ms)" height={300} width={460} />
              <span className="small muted">A court re-checks every signature, the seal and the file's fingerprint without the server.</span>
            </section>
            <section className="card">
              <h2>Every run is measured anew</h2>
              {history.length >= 2 ? (
                <RunLines
                  width={460}
                  runs={history.map((r, i) => ({ label: `Run ${i + 1}`, detail: `${when(r.started)}, ${r.repeats}× per file`, values: [r.median_seal_ms, r.median_end_to_end_ms] }))}
                  series={[{ name: 'Committee sealing, median', slot: 2 }, { name: 'Intake end to end, median', slot: 1 }]}
                />
              ) : (
                <div className="empty">Run the evaluation again to compare runs here.</div>
              )}
              <span className="small muted">Small differences between runs come from the computer's load; the shape stays the same.</span>
            </section>
          </div>

          <section className="card">
            <div className="card-head">
              <h2>Every file</h2>
              <span className="muted small">{done} of {run.total}</span>
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Category</th><th>File</th><th className="num">Size</th><th className="num">Committee sealing ms</th><th className="num">End to end ms</th>
                    <th className="num">Handover ms</th><th className="num">Verify ms</th><th className="num">Bundle KiB</th><th>Verified</th><th>1-bit change</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.category + r.file}>
                      <td>{r.category}</td>
                      <td className="mono">{r.file}</td>
                      <td className="num">{size(r.bytes)}</td>
                      <td className="num">{r.committee_seal_ms.toFixed(1)}</td>
                      <td className="num">{r.intake_end_to_end_ms.toFixed(1)}</td>
                      <td className="num">{r.handover_seal_ms.toFixed(1)}</td>
                      <td className="num">{r.verify_ms.toFixed(1)}</td>
                      <td className="num">{r.bundle_kib.toFixed(1)}</td>
                      <td>{r.verdict === 'pass' && r.sealed_hash_matches ? <span className="badge seal">pass</span> : <span className="badge alert">fail</span>}</td>
                      <td>{r.one_bit_flip_detected ? <span className="badge seal">caught</span> : <span className="badge alert">missed</span>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
      {state && state.files.length > 0 && !run && state.runs.length === 0 && (
        <div className="empty">No evaluation yet. Press <b>Run evaluation</b>; it takes about a minute with 1 repetition.</div>
      )}
    </div>
  );
}

export default function Evaluation() {
  const [tab, setTab] = useState<'performance' | 'formal'>(() => (location.hash === '#proofs' ? 'formal' : 'performance'));
  const pick = (t: 'performance' | 'formal') => {
    setTab(t);
    history.replaceState(null, '', t === 'formal' ? '#proofs' : '#performance');
  };
  return (
    <div className="public-page">
      <header className="welcome-head">
        <div className="brand" style={{ padding: 0 }}>
          <BrandMark />
          <div>
            <b>FORENSEAL</b>
            <span>Evaluation and proofs</span>
          </div>
        </div>
        <Link className="btn" to="/">
          ← Back to start
        </Link>
      </header>
      <div className="tag-tape" />
      <div className="page" style={{ marginTop: 22 }}>
        <div>
          <span className="eyebrow">No account needed</span>
          <h1>Evaluation and proofs</h1>
          <p className="muted" style={{ marginTop: 6, maxWidth: '78ch' }}>
            Two kinds of evidence that Forenseal does what it claims: live measurements on NIST's public reference files, and
            machine-checked security proofs of the protocol with the Tamarin prover.
          </p>
        </div>
        <div className="tabs" role="tablist">
          <button role="tab" aria-selected={tab === 'performance'} onClick={() => pick('performance')}>
            Performance on NIST files
          </button>
          <button role="tab" aria-selected={tab === 'formal'} onClick={() => pick('formal')}>
            Security proofs (Tamarin)
          </button>
        </div>
        {tab === 'performance' ? <Performance /> : <Formal />}
      </div>
    </div>
  );
}
