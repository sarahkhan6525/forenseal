import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { api, type ReportData } from '../api';
import { HashBarcode } from '../components/forensic';
import { IconPrint } from '../components/icons';
import { ErrorBox, fmtTime } from '../components/ui';
import { META_LABELS } from './DraftPage';

const EVENT: Record<string, string> = { INTAKE: 'Seizure / intake', TRANSFER: 'Handover', DERIVE: 'Extraction' };

export default function Report() {
  const { eid } = useParams();
  const [r, setR] = useState<ReportData | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    api.get<ReportData>(`/items/${eid}/report`).then(setR).catch(setError);
  }, [eid]);

  if (!r) return <div className="page">{error ? <ErrorBox error={error} /> : <div className="empty">Preparing report…</div>}</div>;
  const it = r.item;
  const im = it.intake_meta ?? {};
  const who = (u: string | null) => (u ? `${r.people[u]?.name ?? u} (${r.people[u]?.role ?? 'unknown role'})` : '—');
  const attestor = (i: number) => r.committee.attestors[i] ?? `A${i}`;
  const v = r.verification;

  return (
    <div className="page">
      <div className="row no-print">
        <Link className="btn ghost" to={`/items/${it.eid}`}>
          ← Back to item
        </Link>
        <button className="btn primary" onClick={() => window.print()}>
          <IconPrint /> Print or save as PDF
        </button>
        <span className="small muted">Generating this report was recorded in the item's access log.</span>
      </div>

      <article className="doc">
        <header className="doc-head">
          <div>
            <div className="muted" style={{ fontSize: 11, letterSpacing: '0.14em', textTransform: 'uppercase' }}>
              Forenseal · {r.lab_name}
            </div>
            <h1>Chain of Custody Report</h1>
            <div className="muted">
              Item {it.eid} · generated {fmtTime(r.generated_at)}
              {r.generated_by && ` by ${r.generated_by.name} (${r.generated_by.role})`}
            </div>
          </div>
          <HashBarcode hex={it.digest.sha3_256} height={44} />
        </header>

        <h2>1. Evidence</h2>
        <dl className="kv">
          <dt>Item number</dt>
          <dd className="mono">{it.eid}</dd>
          <dt>Description</dt>
          <dd>{it.title}</dd>
          <dt>Evidence type</dt>
          <dd>{it.evidence_type || '—'}</dd>
          <dt>Case / FIR</dt>
          <dd>{it.case_id || '—'}</dd>
          {['location', 'seal_no', 'acquisition_tool', 'description'].map((k) =>
            im[k] ? (
              <div key={k} style={{ display: 'contents' }}>
                <dt>{META_LABELS[k]}</dt>
                <dd>{im[k]}</dd>
              </div>
            ) : null,
          )}
          <dt>File</dt>
          <dd>
            {it.file_name} · {it.digest.size.toLocaleString()} bytes
          </dd>
          <dt>Current custodian</dt>
          <dd>{who(it.holder)}</dd>
        </dl>

        <h2>2. Hash values of the electronic record</h2>
        <table>
          <thead>
            <tr>
              <th>Algorithm</th>
              <th>Value</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>SHA-256</td>
              <td className="hash">{it.digest.sha256}</td>
              <td>Sealed at intake</td>
            </tr>
            <tr>
              <td>SHA3-256</td>
              <td className="hash">{it.digest.sha3_256}</td>
              <td>Sealed at intake</td>
            </tr>
            <tr>
              <td>SHA-1</td>
              <td className="hash">{it.legacy.sha1 || '—'}</td>
              <td>For reference only</td>
            </tr>
            <tr>
              <td>MD5</td>
              <td className="hash">{it.legacy.md5 || '—'}</td>
              <td>For reference only</td>
            </tr>
          </tbody>
        </table>

        <h2>3. Custody history</h2>
        <table>
          <thead>
            <tr>
              <th>No.</th>
              <th>Date and time</th>
              <th>Event</th>
              <th>Released by</th>
              <th>Received by / custodian</th>
              <th>Purpose / tool</th>
              <th>Committee seal</th>
            </tr>
          </thead>
          <tbody>
            {it.chain.map((c) => (
              <tr key={c.log_index}>
                <td className="num">{c.seq + 1}</td>
                <td>{fmtTime(c.time)}</td>
                <td>{EVENT[c.type] ?? c.type}</td>
                <td>{who(c.from)}</td>
                <td>{who(c.to)}</td>
                <td>{c.type === 'DERIVE' ? `${c.tool?.name} ${c.tool?.version} from ${c.parents.join(', ')}` : c.meta.purpose || c.meta.location || '—'}</td>
                <td>
                  {c.signers.map(attestor).join(', ')}
                  <div className="hash muted">key period {c.period} · {c.record_hash.slice(0, 16)}…</div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="muted" style={{ marginTop: 6 }}>
          Every row above carries the ML-DSA-65 signatures of the people involved and one threshold ML-DSA-44 signature by {r.committee.t} of the{' '}
          {r.committee.n} committee members.
        </p>

        {r.parents.length > 0 && (
          <>
            <h2>4. Source evidence</h2>
            <table>
              <tbody>
                {r.parents.map((p) => (
                  <tr key={p.eid}>
                    <td className="mono">{p.eid}</td>
                    <td>{p.title}</td>
                    <td className="hash">SHA-256 {p.digest.sha256}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        )}

        <h2>{r.parents.length > 0 ? 5 : 4}. Independent verification</h2>
        <p>
          Result: <b>{v.verdict === 'pass' ? 'VERIFIED' : 'FAILED'}</b>, checked against the published genesis key only (key periods {v.periods.join(', ')}).
        </p>
        <table>
          <tbody>
            {v.checks.map((c) => (
              <tr key={c.id}>
                <td style={{ width: 70 }}>
                  <span className="badge">{c.status === 'pass' ? 'PASS' : c.status === 'fail' ? 'FAIL' : c.status === 'warning' ? 'NOTE' : 'N/A'}</span>
                </td>
                <td>
                  <b>{c.title}</b>
                  {c.details.length > 0 && <div className="muted">{c.details.join(' ')}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        <h2>{r.parents.length > 0 ? 6 : 5}. Committee and keys</h2>
        <dl className="kv">
          <dt>Threshold</dt>
          <dd>
            {r.committee.t} of {r.committee.n}: {r.committee.attestors.join(', ')}
          </dd>
          <dt>Genesis key (SHA3-256)</dt>
          <dd className="hash">{r.committee.genesis_fingerprint}</dd>
          {r.committee.periods.map((p) => (
            <div key={p.period} style={{ display: 'contents' }}>
              <dt>Key period {p.period}</dt>
              <dd className="hash">
                {p.key_fingerprint.slice(0, 32)}… {p.ended ? `(closed ${fmtTime(p.ended)}, shares destroyed)` : '(current)'}
              </dd>
            </div>
          ))}
        </dl>

        <h2>{r.parents.length > 0 ? 7 : 6}. Hash details for the Section 63(4) certificate (Bharatiya Sakshya Adhiniyam, 2023)</h2>
        <div className="doc-box">
          <p>
            Hash value of the electronic record — <b>SHA-256</b>: <span className="hash">{it.digest.sha256}</span>
          </p>
          <p style={{ marginTop: 4 }}>
            For forms that ask for them: SHA-1 <span className="hash">{it.legacy.sha1}</span>, MD5 <span className="hash">{it.legacy.md5}</span>
          </p>
          <p className="muted" style={{ marginTop: 6 }}>
            This section only pre-fills the hash values that the certificate in the Schedule asks for. Part A must be completed and signed by the person
            producing the record and Part B by the expert. This report does not replace that certificate and is not legal advice.
          </p>
        </div>

        <div className="sign-lines">
          <div>Prepared by (name, designation, date)</div>
          <div>Examined / verified by expert (name, designation, date)</div>
        </div>
        <p className="muted" style={{ marginTop: 18, fontSize: 10.5 }}>
          Independent check: export the custody bundle for {it.eid} and run <span className="mono">scripts/verify.sh bundle.json evidence-file</span> with the
          published genesis file. Generated by Forenseal, quantum-safe evidence custody.
        </p>
      </article>
    </div>
  );
}
