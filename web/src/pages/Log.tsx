import { api } from '../api';
import { ErrorBox, fmtTime, usePoll } from '../components/ui';

type Entry = { log_index: number; kind: string; label: string; period: number; signers: number[]; record_hash: string; time: string };

const KIND: Record<string, [string, string]> = {
  event: ['seal', 'Custody event'],
  handler_cert: ['info', 'Key certificate'],
  handover: ['tape', 'Key handover'],
};

export default function Log() {
  const { data, error } = usePoll(() => api.get<Entry[]>('/log?limit=300'), 5000);
  return (
    <div className="page">
      <div className="page-head">
        <div>
          <span className="eyebrow">Sealed log</span>
          <h1>Everything the committee has sealed</h1>
          <p>Newest first. Every attestor keeps its own copy of this log and stamps its Merkle root in archive anchors, so no entry can be removed or reordered unnoticed.</p>
        </div>
      </div>
      <ErrorBox error={error} />
      <div className="card">
        {!data ? (
          <div className="empty">Loading…</div>
        ) : data.length === 0 ? (
          <div className="empty">Nothing sealed yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th className="num">#</th>
                  <th>Kind</th>
                  <th>Record</th>
                  <th>Sealed by</th>
                  <th>Record hash</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {data.map((e) => {
                  const [cls, label] = KIND[e.kind] ?? ['', e.kind];
                  return (
                    <tr key={e.log_index}>
                      <td className="num mono">{String(e.log_index).padStart(4, '0')}</td>
                      <td>
                        <span className={`badge ${cls}`}>{label}</span>
                      </td>
                      <td>{e.label}</td>
                      <td className="small mono">
                        A{e.signers.join(' A')} · P{e.period}
                      </td>
                      <td className="hash small muted">{e.record_hash.slice(0, 16)}…</td>
                      <td className="small">{fmtTime(e.time)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
