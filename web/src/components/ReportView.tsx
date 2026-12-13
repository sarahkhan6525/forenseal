import type { Report } from '../api';
import { IconCheck, IconX } from './icons';
import { fmtTime } from './ui';

const LABEL: Record<string, [string, string]> = {
  pass: ['seal', 'PASS'],
  fail: ['alert', 'FAIL'],
  warning: ['tape', 'NOTE'],
  not_applicable: ['', 'N/A'],
};

export default function ReportView({ report }: { report: Report }) {
  const pass = report.verdict === 'pass';
  return (
    <div className="certificate">
      <div className={`certificate-head ${report.verdict}`}>
        <span style={{ width: 44, height: 44, display: 'inline-flex', color: pass ? 'var(--seal)' : 'var(--alert)', flex: 'none' }}>{pass ? <IconCheck /> : <IconX />}</span>
        <div>
          <span className="eyebrow" style={{ color: pass ? 'var(--seal)' : 'var(--alert)' }}>
            Independent verification
          </span>
          <h2>{pass ? 'Chain of custody verified' : 'Verification failed'}</h2>
          <span className="small muted mono">
            {report.subject} · key periods {report.periods.join(', ')} · checked against the published genesis key only
          </span>
        </div>
      </div>
      <div className="checks">
        {report.checks.map((c) => {
          const [cls, text] = LABEL[c.status] ?? ['', c.status];
          return (
            <div className="check" key={c.id}>
              <span className={`badge ${cls}`} style={{ justifySelf: 'start', alignSelf: 'start' }}>
                {c.id} · {text}
              </span>
              <div>
                <b>{c.title}</b>
                {c.details.length > 0 && (
                  <ul>
                    {c.details.map((d, i) => (
                      <li key={i}>{d}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          );
        })}
      </div>
      {report.timeline.length > 0 && (
        <details style={{ padding: '10px 18px', borderTop: '1px solid var(--line)' }}>
          <summary className="small">Records checked ({report.timeline.length})</summary>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Record</th>
                  <th>Item</th>
                  <th>People</th>
                  <th>Committee</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {report.timeline.map((t) => (
                  <tr key={t.log_index}>
                    <td className="num mono">{t.log_index}</td>
                    <td>{t.type}</td>
                    <td className="mono small">{t.eid}</td>
                    <td className="small">{t.from ? `${t.from} → ${t.to}` : t.to}</td>
                    <td className="small mono">
                      A{t.signers.join(' A')} · P{t.period}
                    </td>
                    <td className="small">{fmtTime(t.time)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  );
}
