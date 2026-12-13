import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { api, type ItemSummary } from '../api';
import { useAuth } from '../App';
import { EvidenceIcon } from '../components/icons';
import { ErrorBox, Person, fmtSize, fmtTime, usePoll, useHandlers } from '../components/ui';

export default function Items() {
  const { user } = useAuth();
  const people = useHandlers();
  const { data, error } = usePoll(() => api.get<ItemSummary[]>('/items'), 6000);
  const [q, setQ] = useState('');
  const [kase, setKase] = useState('');
  const [type, setType] = useState('');
  const [mineOnly, setMineOnly] = useState(false);

  const cases = useMemo(() => [...new Set((data ?? []).map((i) => i.case_id).filter(Boolean))].sort(), [data]);
  const types = useMemo(() => [...new Set((data ?? []).map((i) => i.evidence_type).filter(Boolean))].sort(), [data]);
  const rows = (data ?? []).filter((i) => {
    if (kase && i.case_id !== kase) return false;
    if (type && i.evidence_type !== type) return false;
    if (mineOnly && i.holder !== user!.username) return false;
    const t = q.trim().toLowerCase();
    if (!t) return true;
    return [i.eid, i.title, i.case_id, i.holder, i.file_name, i.sha256].some((v) => (v ?? '').toLowerCase().includes(t));
  });

  return (
    <div className="page">
      <div className="page-head">
        <div>
          <span className="eyebrow">Evidence locker</span>
          <h1>All evidence</h1>
          <p>Every seized item and every file extracted from one. Open an item to see its sealed chain of custody.</p>
        </div>
        <Link className="btn primary" to="/intake">
          New intake
        </Link>
      </div>
      <ErrorBox error={error} />
      <div className="card">
        <div className="form-grid">
          <div className="field">
            <label htmlFor="q">Search</label>
            <input id="q" type="search" placeholder="Item, title, file, holder or SHA-256" value={q} onChange={(e) => setQ(e.target.value)} />
          </div>
          <div className="field">
            <label htmlFor="case">Case</label>
            <select id="case" value={kase} onChange={(e) => setKase(e.target.value)}>
              <option value="">All cases</option>
              {cases.map((c) => (
                <option key={c}>{c}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="type">Evidence type</label>
            <select id="type" value={type} onChange={(e) => setType(e.target.value)}>
              <option value="">All types</option>
              {types.map((c) => (
                <option key={c}>{c}</option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="mine">Holder</label>
            <select id="mine" value={mineOnly ? 'me' : ''} onChange={(e) => setMineOnly(e.target.value === 'me')}>
              <option value="">Anyone</option>
              <option value="me">In my custody</option>
            </select>
          </div>
        </div>
        {!data ? (
          <div className="empty">Loading…</div>
        ) : rows.length === 0 ? (
          <div className="empty">{data.length === 0 ? 'No evidence yet. Start with a new intake.' : 'Nothing matches these filters.'}</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th></th>
                  <th>Item</th>
                  <th>Case</th>
                  <th>Holder</th>
                  <th className="num">Records</th>
                  <th className="num">Size</th>
                  <th>SHA-256</th>
                  <th>Registered</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((i) => (
                  <tr key={i.eid}>
                    <td style={{ width: 28, color: 'var(--tape)' }}>
                      <span style={{ width: 18, height: 18, display: 'inline-flex' }} title={i.evidence_type}>
                        <EvidenceIcon type={i.evidence_type} />
                      </span>
                    </td>
                    <td>
                      <Link to={`/items/${i.eid}`}>
                        <b>{i.title}</b>
                      </Link>
                      <div className="muted small mono">
                        {i.eid}
                        {i.parents.length > 0 && ` ← ${i.parents.join(', ')}`}
                      </div>
                    </td>
                    <td className="small mono">{i.case_id || '—'}</td>
                    <td className="small">
                      <Person id={i.holder} map={people} />
                    </td>
                    <td className="num">{i.seq + 1}</td>
                    <td className="num small">{fmtSize(i.size)}</td>
                    <td className="hash small muted">{i.sha256.slice(0, 12)}…</td>
                    <td className="small">{fmtTime(i.created)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <span className="small muted">
          {rows.length} of {data?.length ?? 0} item(s)
        </span>
      </div>
    </div>
  );
}
