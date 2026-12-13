// Tamarin results from formal/results: the proved lemmas and the weakened variants.
// If tamarin-prover is installed the proofs can be re-run from this page.
import { useEffect, useState } from 'react';
import { api } from '../api';
import { IconCheck, IconX } from '../components/icons';
import { ErrorBox } from '../components/ui';

type Lemma = { name: string; kind: string; result: string; steps: number };
type Summary = { file: string; lemmas: Lemma[]; seconds: number | null; updated: number | null };
type FormalState = { model: Summary; variants: Summary[]; tamarin: string | null; running: boolean; started: number | null; log: string[]; exit_code: number | null };

const MEANING: Record<string, { title: string; text: string; group: 'sanity' | 'security' }> = {
  exec_intake_sealed: { title: 'An intake can be sealed', text: 'The model can actually run: evidence is registered, sealed and accepted by a court.', group: 'sanity' },
  exec_handover_sealed: { title: 'A handover can be sealed', text: 'A two-person handover can be completed and accepted.', group: 'sanity' },
  exec_sealed_despite_one_compromised_attestor: { title: 'Works with one attestor hacked', text: 'Sealing still succeeds while one attestor is under the attacker’s control.', group: 'sanity' },
  P1_threshold_unforgeability: { title: 'P1 · No forged records', text: 'Every record a court accepts was approved by at least two attestors that were never hacked in that key period.', group: 'security' },
  P2_handover_consent: { title: 'P2 · Both people agreed', text: 'Every accepted handover was signed by both the sender and the receiver, unless one of their own keys was stolen.', group: 'security' },
  P3_fork_freedom: { title: 'P3 · No two versions of history', text: 'Two different next steps for the same item can never both be accepted.', group: 'security' },
  P4a_partials_need_compromise: { title: 'P4a · Signing needs a break-in', text: 'The attacker can sign for an attestor only after breaking into that attestor in that key period.', group: 'security' },
  P4b_erasure: { title: 'P4b · Erased keys stay gone', text: 'After an attestor erases its old key share at a key change, a later break-in cannot get it.', group: 'security' },
  P4c_isolation_across_periods: { title: 'P4c · Old break-ins do not help', text: 'Breaking into an attestor in another key period does not help forge records of this period.', group: 'security' },
};
const VARIANT: Record<string, { removed: string; attack: Record<string, string> }> = {
  v1_two_compromised: {
    removed: 'Attacker may hack TWO attestors (more than 3-of-4 can tolerate)',
    attack: { attack_fork_sealed: 'Two different handovers of one item both sealed', attack_record_without_two_honest_approvals: 'A record sealed with fewer than two honest approvals' },
  },
  v2_no_vote_lock: { removed: 'Attestors may approve two different next steps', attack: { attack_fork_sealed: 'Two different handovers of one item both sealed' } },
  v3_no_sender_check: { removed: 'Attestors do not check the sender’s signature', attack: { attack_handover_without_sender_consent: 'A handover accepted that the sender never signed' } },
};
const when = (t: number | null) => (t ? new Date(t * 1000).toLocaleString([], { day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : '—');

export default function Formal() {
  const [st, setSt] = useState<FormalState | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [model, setModel] = useState<string | null>(null);

  const load = () => api.get<FormalState>('/formal').then(setSt).catch(setError);
  useEffect(() => {
    load();
  }, []);
  useEffect(() => {
    if (!st?.running) return;
    const t = window.setTimeout(load, 2000);
    return () => window.clearTimeout(t);
  }, [st]);

  const rerun = async () => {
    setError(null);
    try {
      await api.post('/formal/run');
      load();
    } catch (e) {
      setError(e);
    }
  };
  const showModel = async () => {
    if (model) return setModel(null);
    try {
      setModel((await api.get<{ text: string }>('/formal/model')).text);
    } catch (e) {
      setError(e);
    }
  };

  if (!st) return <div className="page">{error ? <ErrorBox error={error} /> : <div className="empty">Loading the proofs…</div>}</div>;
  const lemmas = st.model.lemmas;
  const proved = lemmas.filter((l) => l.result === 'verified');
  const security = lemmas.filter((l) => MEANING[l.name]?.group !== 'sanity');
  const attacks = st.variants.flatMap((v) => v.lemmas.map((l) => ({ ...l, variant: v.file })));
  const found = attacks.filter((a) => a.result === 'verified');
  const allGood = lemmas.length > 0 && proved.length === lemmas.length && found.length === attacks.length;

  return (
    <div className="page">
      <ErrorBox error={error} />
      <div className={`callout ${allGood ? 'seal' : 'alert'}`}>
        <div className="row" style={{ flexWrap: 'nowrap', alignItems: 'flex-start', gap: 10 }}>
          <span className="stego-ico">{allGood ? <IconCheck /> : <IconX />}</span>
          <div>
            <b>
              {proved.length} of {lemmas.length} properties proved
            </b>{' '}
            (all {security.filter((l) => l.result === 'verified').length} security properties), and {found.length} of {attacks.length} expected attacks found when a
            protection is removed.
            <div className="small muted" style={{ marginTop: 4 }}>
              Tamarin prover (symbolic model, unbounded sessions, active network attacker) · proof time {st.model.seconds?.toFixed(0) ?? '?'} s · results from {when(st.model.updated)}
            </div>
          </div>
        </div>
      </div>

      <div className="stats">
        <div className="stat ok"><b>{security.filter((l) => l.result === 'verified').length}/{security.length}</b><span>Security properties proved</span></div>
        <div className="stat ok"><b>{lemmas.filter((l) => MEANING[l.name]?.group === 'sanity' && l.result === 'verified').length}/{lemmas.filter((l) => MEANING[l.name]?.group === 'sanity').length}</b><span>Model can really run</span></div>
        <div className="stat ok"><b>{found.length}/{attacks.length}</b><span>Attacks found on weakened models</span></div>
        <div className="stat"><b>{lemmas.reduce((a, l) => a + l.steps, 0)}</b><span>Proof steps, main model</span></div>
      </div>

      <section className="card">
        <div className="card-head">
          <h2>What is proved</h2>
          <span className="muted small">model: formal/forenseal.spthy</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Property</th>
                <th>In plain words</th>
                <th>Result</th>
                <th className="num">Proof steps</th>
              </tr>
            </thead>
            <tbody>
              {lemmas.map((l) => (
                <tr key={l.name}>
                  <td>
                    <b>{MEANING[l.name]?.title ?? l.name}</b>
                    <div className="mono small muted">{l.name}</div>
                  </td>
                  <td className="small">{MEANING[l.name]?.text ?? (l.kind === 'all-traces' ? 'Holds in every possible run.' : 'Some run reaches this state.')}</td>
                  <td>{l.result === 'verified' ? <span className="badge seal">proved</span> : <span className="badge alert">{l.result}</span>}</td>
                  <td className="num">{l.steps}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="card">
        <div className="card-head">
          <h2>Remove a protection, and the attack appears</h2>
          <span className="muted small">shows the proofs depend on exactly these protections</span>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Weakened model</th>
                <th>Protection removed</th>
                <th>Attack Tamarin finds</th>
                <th>Result</th>
                <th className="num">Steps</th>
              </tr>
            </thead>
            <tbody>
              {attacks.map((a) => (
                <tr key={a.variant + a.name}>
                  <td className="mono small">{a.variant}</td>
                  <td className="small">{VARIANT[a.variant]?.removed ?? ''}</td>
                  <td className="small">{VARIANT[a.variant]?.attack[a.name] ?? a.name}</td>
                  <td>{a.result === 'verified' ? <span className="badge alert">attack found</span> : <span className="badge">{a.result}</span>}</td>
                  <td className="num">{a.steps}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <span className="small muted">"Attack found" is the expected result here: it shows each protection in the real model is needed.</span>
      </section>

      <div className="cols-2 eval-2">
        <section className="card">
          <h2>What the attacker may do</h2>
          <ul className="small" style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 6 }}>
            <li>Control the coordinator, the network and every message: read, drop, replay, inject.</li>
            <li>Break into one attestor in each key period and sign with its key share.</li>
            <li>Steal any handler's personal key (P2 then excludes that handler).</li>
            <li>Break in after a key change (erased shares are gone).</li>
          </ul>
        </section>
        <section className="card">
          <h2>Not covered by these proofs</h2>
          <ul className="small" style={{ margin: 0, paddingLeft: 18, display: 'grid', gap: 6 }}>
            <li>Strength of ML-DSA and threshold ML-DSA themselves (assumed secure, as standardised by NIST).</li>
            <li>Committee sizes other than 3-of-4 (same argument, not machine-checked).</li>
            <li>Timestamps, liveness and the human operator approvals (they only add refusals).</li>
            <li>The steganography features.</li>
          </ul>
        </section>
      </div>

      <section className="card">
        <div className="card-head">
          <h2>Run the proofs yourself</h2>
          <div className="row">
            <button className="btn" onClick={showModel}>
              {model ? 'Hide the model' : 'Show the model'}
            </button>
            {st.tamarin && (
              <button className="btn primary" onClick={rerun} disabled={st.running}>
                {st.running ? 'Proving…' : 'Re-run all proofs'}
              </button>
            )}
          </div>
        </div>
        {st.tamarin ? (
          <span className="small muted">
            Tamarin is installed ({st.tamarin}). Re-running takes a few minutes; the tables above update when it finishes.
            {st.exit_code != null && st.exit_code !== 0 && ' The last run stopped with an error; see the log below.'}
          </span>
        ) : (
          <span className="small muted">
            The Tamarin prover is not installed on this computer, so the tables show the saved results. To re-run them here: install it with{' '}
            <code>brew install tamarin-prover/tap/tamarin-prover</code>, restart Forenseal, and press <b>Re-run all proofs</b>; or in Terminal run{' '}
            <code>bash formal/run_proofs.sh</code>.
          </span>
        )}
        {(st.running || st.log.length > 0) && <pre className="signbox">{st.log.join('\n') || 'Starting…'}</pre>}
        {model && <pre className="signbox model-src">{model}</pre>}
      </section>
    </div>
  );
}
