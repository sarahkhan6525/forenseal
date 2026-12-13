// Role desks: each role lands on its own workspace.
import { useMemo, useState, type FormEvent, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { api, type Draft, type ItemSummary, type LookupHit, type Stats, type User } from '../api';
import { useAuth } from '../App';
import { CommitteeRing } from '../components/forensic';
import { EvidenceIcon, IconExtract, IconHandover, IconPlus, IconPrint, IconScale, IconSearch } from '../components/icons';
import { ErrorBox, Person, TypeBadge, fmtTime, usePoll, useHandlers } from '../components/ui';
import { DESK, roleKey } from '../lib/roles';

type LogEntry = { log_index: number; kind: string; label: string; period: number; signers: number[]; time: string };
type CommitteeView = { t: number; n: number; period: number; attestors: { id: number; name: string; online: boolean; paused: boolean }[] };

export function HashLookup() {
  const [q, setQ] = useState('');
  const [hits, setHits] = useState<LookupHit[] | null>(null);
  const [error, setError] = useState<unknown>(null);
  const run = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      setHits(await api.get<LookupHit[]>(`/lookup?q=${encodeURIComponent(q)}`));
    } catch (err) {
      setError(err);
      setHits(null);
    }
  };
  return (
    <div className="stack">
      <form className="lookup" onSubmit={run} role="search">
        <input type="search" placeholder="Paste a SHA-256 / SHA3 / MD5 / SHA-1 hash, item or case number" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Hash or item lookup" />
        <button className="btn">
          <IconSearch /> Look up
        </button>
      </form>
      <ErrorBox error={error} />
      {hits &&
        (hits.length === 0 ? (
          <div className="callout small">No sealed evidence matches. A file whose hash is not here was never registered, or has been changed.</div>
        ) : (
          <div className="stack small">
            {hits.map((h) => (
              <Link key={h.eid} to={`/items/${h.eid}`} className="spread callout seal">
                <span>
                  <b className="mono">{h.eid}</b> {h.title} {h.case_id && <span className="muted">· {h.case_id}</span>}
                </span>
                <span className="badge seal">matched {h.matched}</span>
              </Link>
            ))}
          </div>
        ))}
    </div>
  );
}

function Tiles({ tiles }: { tiles: { n: number | string; label: string; tone?: '' | 'hot' | 'ok' | 'bad' }[] }) {
  return (
    <div className="stats">
      {tiles.map((t) => (
        <div key={t.label} className={`stat ${t.tone ?? ''}`}>
          <b>{t.n}</b>
          <span>{t.label}</span>
        </div>
      ))}
    </div>
  );
}

function Inbox({ todo, people, title = 'Needs your action', empty = 'Nothing waiting for you.', acceptLabel = 'Verify and accept' }: {
  todo: Draft[]; people: Record<string, User>; title?: string; empty?: string; acceptLabel?: string;
}) {
  return (
    <section className={`card ${todo.length ? 'attention' : ''}`}>
      <div className="card-head">
        <h2>{title}</h2>
        <span className={`badge ${todo.length ? 'tape' : ''}`}>{todo.length}</span>
      </div>
      {todo.length === 0 ? (
        <div className="empty">{empty}</div>
      ) : (
        <div className="table-wrap">
          <table>
            <tbody>
              {todo.map((d) => (
                <tr key={d.id}>
                  <td style={{ width: 110 }}>
                    <TypeBadge type={d.type} />
                  </td>
                  <td>
                    <b>{d.title}</b>
                    <div className="muted small mono">{d.eid}</div>
                  </td>
                  <td className="small">
                    {d.status === 'awaiting_receiver' ? (
                      <>
                        From <Person id={d.from} map={people} />
                        {d.body.meta.purpose && <div className="muted">for {d.body.meta.purpose}</div>}
                      </>
                    ) : (
                      'Your signature is needed'
                    )}
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <Link className="btn small primary" to={`/drafts/${d.id}`}>
                      {d.status === 'awaiting_receiver' ? acceptLabel : 'Review and sign'}
                    </Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function ItemTable({ rows, people, cols, empty, actions }: {
  rows: ItemSummary[]; people: Record<string, User>; empty: string;
  cols: ('case' | 'seal' | 'holder' | 'from' | 'when' | 'records')[]; actions?: (i: ItemSummary) => ReactNode;
}) {
  if (rows.length === 0) return <div className="empty">{empty}</div>;
  const head: Record<string, string> = { case: 'Case', seal: 'Seal / bag', holder: 'Custodian', from: 'Received from', when: 'Last movement', records: 'Records' };
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th></th>
            <th>Item</th>
            {cols.map((c) => (
              <th key={c}>{head[c]}</th>
            ))}
            {actions && <th></th>}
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
              {cols.map((c) => (
                <td key={c} className="small">
                  {c === 'case' && <span className="mono">{i.case_id || '—'}</span>}
                  {c === 'seal' && <span className="mono">{i.seal_no || '—'}</span>}
                  {c === 'holder' && <Person id={i.holder} map={people} />}
                  {c === 'from' && <Person id={i.last_from} map={people} />}
                  {c === 'when' && fmtTime(i.last_time)}
                  {c === 'records' && <span className="num">{i.seq + 1}</span>}
                </td>
              ))}
              {actions && <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>{actions(i)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function LiveLog({ log }: { log: LogEntry[] | null }) {
  return (
    <section className="card">
      <div className="card-head">
        <h2>Sealed log · live</h2>
        <Link to="/log" className="small">
          Full log →
        </Link>
      </div>
      {!log || log.length === 0 ? (
        <div className="empty">Nothing sealed yet.</div>
      ) : (
        <div className="terminal" aria-live="polite">
          {log.map((l) => (
            <div key={l.log_index}>
              <span className="t">{new Date(l.time).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
              <span className={`k-${l.kind}`}>#{String(l.log_index).padStart(4, '0')}</span> {l.label}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}

function DeskHead({ eyebrow, title, tagline, action }: { eyebrow: string; title: string; tagline: string; action?: ReactNode }) {
  return (
    <div className="page-head">
      <div>
        <span className="eyebrow">{eyebrow}</span>
        <h1>{title}</h1>
        <p>{tagline}</p>
      </div>
      {action}
    </div>
  );
}

export default function Home() {
  const { user } = useAuth();
  const people = useHandlers();
  const stats = usePoll(() => api.get<Stats>('/stats'), 4000);
  const drafts = usePoll(() => api.get<Draft[]>('/drafts'), 4000);
  const items = usePoll(() => api.get<ItemSummary[]>('/items'), 5000);
  const log = usePoll(() => api.get<LogEntry[]>('/log?limit=12'), 5000);
  const rk = roleKey(user);
  const desk = DESK[rk];
  const me = user!.username;
  const all = items.data ?? [];
  const todo = (drafts.data ?? []).filter(
    (d) => (d.status === 'awaiting_receiver' && d.to === me) || (d.status === 'awaiting_signature' && d.creator === me),
  );
  const outgoing = (drafts.data ?? []).filter((d) => d.status === 'awaiting_receiver' && d.creator === me);
  const mine = all.filter((i) => i.holder === me);
  const s = stats.data;
  const name = user!.name;
  const waits = (drafts.data ?? []).filter((d) => d.status === 'awaiting_committee');
  const err = (
    <>
      <ErrorBox error={stats.error || drafts.error || items.error} />
      {waits.length > 0 && (
        <section className="card attention">
          <div className="card-head">
            <h2>
              <span className="pulse-dot" style={{ marginRight: 8 }} />
              Waiting for attestor operators
            </h2>
            <span className="badge tape">{waits.length}</span>
          </div>
          <p className="small muted" style={{ marginTop: 0 }}>
            Sensitive steps you signed. They are sealed as soon as {stats.data?.t ?? 3} attestor operators approve them in their consoles.
          </p>
          {waits.map((d) => (
            <Link key={d.id} to={`/drafts/${d.id}`} className="spread small" style={{ padding: '6px 0' }}>
              <span>
                {d.title} · <Person id={d.from ?? d.creator} map={people} /> → <Person id={d.to} map={people} />
              </span>
              <span>{(d.reason?.votes ?? []).filter((v) => v.state === 'approved').length} approved</span>
            </Link>
          ))}
        </section>
      )}
    </>
  );

  if (rk === 'officer') {
    const seized = all.filter((i) => i.created_by === me);
    return (
      <div className="page">
        <DeskHead eyebrow={desk.desk} title={`Welcome, ${name}`} tagline={desk.tagline} />
        {err}
        <Link to="/intake" className="hero-action">
          <div className="tag-tape" />
          <div className="hero-body">
            <span className="hero-icon">
              <IconPlus />
            </span>
            <div>
              <b>Register seized evidence</b>
              <p className="muted small">Fingerprint the file on this computer, record the seizure details and seal it with the committee.</p>
            </div>
            <span className="btn primary">Start</span>
          </div>
        </Link>
        <Tiles tiles={[
          { n: todo.length, label: 'Waiting for you', tone: todo.length ? 'hot' : '' },
          { n: seized.length, label: 'Registered by you' },
          { n: mine.length, label: 'Still in your custody' },
          { n: outgoing.length, label: 'Awaiting receiver', tone: outgoing.length ? 'hot' : '' },
        ]} />
        <Inbox todo={todo} people={people} />
        <section className="card">
          <div className="card-head">
            <h2>My seizures</h2>
            <span className="muted small">Where everything you registered is now</span>
          </div>
          <ItemTable rows={seized} people={people} cols={['case', 'seal', 'holder', 'when']} empty="You have not registered any evidence yet." />
        </section>
        {outgoing.length > 0 && (
          <section className="card">
            <h2>Handovers waiting for the receiver</h2>
            {outgoing.map((d) => (
              <Link key={d.id} to={`/drafts/${d.id}`} className="spread small">
                <span>
                  {d.title} → <Person id={d.to} map={people} />
                </span>
                <span className="badge tape">awaiting receiver</span>
              </Link>
            ))}
          </section>
        )}
      </div>
    );
  }

  if (rk === 'analyst') {
    const extracted = all.filter((i) => i.created_by === me && i.parents.length > 0);
    return (
      <div className="page">
        <DeskHead eyebrow={desk.desk} title={`Welcome, ${name}`} tagline={desk.tagline} action={<Link className="btn" to="/intake">Register lab acquisition</Link>} />
        {err}
        <Tiles tiles={[
          { n: todo.length, label: 'Incoming for you', tone: todo.length ? 'hot' : '' },
          { n: mine.length, label: 'Examination queue' },
          { n: extracted.length, label: 'Extractions recorded' },
          { n: s ? `${s.attestors_up}/${s.n}` : '–', label: 'Attestors online', tone: s && s.attestors_up >= s.t ? 'ok' : 'bad' },
        ]} />
        <Inbox todo={todo} people={people} title="Incoming evidence" empty="No evidence waiting to be checked in." acceptLabel="Verify and take custody" />
        <section className="card">
          <div className="card-head">
            <h2>Examination queue</h2>
            <span className="muted small">Evidence currently in your custody</span>
          </div>
          <ItemTable rows={mine} people={people} cols={['case', 'from', 'when', 'records']} empty="Your queue is empty."
            actions={(i) => (
              <span className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                <Link className="btn small" to={`/items/${i.eid}?do=derive`}>
                  <IconExtract /> Extract
                </Link>
                <Link className="btn small" to={`/items/${i.eid}?do=transfer`}>
                  <IconHandover /> Hand over
                </Link>
              </span>
            )} />
        </section>
        <div className="cols-2">
          <section className="card">
            <h2>Extractions you recorded</h2>
            <ItemTable rows={extracted} people={people} cols={['holder', 'when']} empty="No extractions yet." />
          </section>
          <section className="card">
            <h2>Hash lookup</h2>
            <HashLookup />
          </section>
        </div>
      </div>
    );
  }

  if (rk === 'storekeeper') {
    const today = new Date().toDateString();
    const checkedInToday = mine.filter((i) => i.last_event === 'TRANSFER' && new Date(i.last_time).toDateString() === today).length;
    return (
      <div className="page">
        <DeskHead eyebrow={desk.desk} title="Evidence room register" tagline={desk.tagline} />
        {err}
        <Tiles tiles={[
          { n: mine.length, label: 'Items in storage' },
          { n: todo.length, label: 'Waiting to be checked in', tone: todo.length ? 'hot' : '' },
          { n: checkedInToday, label: 'Checked in today' },
          { n: outgoing.length, label: 'Releases pending' },
        ]} />
        <Inbox todo={todo} people={people} title="Check-in queue" empty="Nothing waiting to be checked in." acceptLabel="Verify and check in" />
        <section className="card">
          <div className="card-head">
            <h2>Storage register</h2>
            <span className="muted small">Releasing an item needs a signed handover</span>
          </div>
          <ItemTable rows={mine} people={people} cols={['case', 'seal', 'from', 'when']} empty="The evidence room is empty."
            actions={(i) => (
              <Link className="btn small" to={`/items/${i.eid}?do=transfer`}>
                <IconHandover /> Release
              </Link>
            )} />
        </section>
        <section className="card">
          <h2>Find an item by hash, seal or case</h2>
          <HashLookup />
        </section>
      </div>
    );
  }

  if (rk === 'court') {
    return <CourtDesk all={all} mine={mine} todo={todo} people={people} stats={s} err={err} name={name} tagline={desk.tagline} />;
  }

  return <AdminDesk all={all} todo={todo} people={people} stats={s} log={log.data} err={err} name={name} tagline={desk.tagline} />;
}

function CourtDesk({ all, mine, todo, people, stats, err, name, tagline }: {
  all: ItemSummary[]; mine: ItemSummary[]; todo: Draft[]; people: Record<string, User>; stats: Stats | null; err: ReactNode; name: string; tagline: string;
}) {
  const cases = useMemo(() => {
    const m = new Map<string, ItemSummary[]>();
    all.forEach((i) => m.set(i.case_id || 'No case number', [...(m.get(i.case_id || 'No case number') ?? []), i]));
    return [...m.entries()].sort();
  }, [all]);
  return (
    <div className="page">
      <DeskHead eyebrow="Court desk" title={`Welcome, ${name}`} tagline={tagline} action={<Link className="btn primary" to="/verify"><IconScale /> Verify a bundle</Link>} />
      {err}
      <Tiles tiles={[
        { n: cases.length, label: 'Cases' },
        { n: all.length, label: 'Evidence items' },
        { n: mine.length, label: 'Submitted to you' },
        { n: stats ? `${stats.attestors_up}/${stats.n}` : '–', label: 'Attestors online', tone: stats && stats.attestors_up >= stats.t ? 'ok' : 'bad' },
      ]} />
      {todo.length > 0 && <Inbox todo={todo} people={people} title="Submissions to the court" acceptLabel="Verify and receive" />}
      {cases.map(([c, rows]) => (
        <section key={c} className="card">
          <div className="card-head">
            <div>
              <span className="eyebrow">Case</span>
              <h2 style={{ textTransform: 'none', fontSize: 18, marginTop: 2 }}>{c}</h2>
            </div>
            <span className="muted small">{rows.length} item(s)</span>
          </div>
          <ItemTable rows={rows} people={people} cols={['holder', 'records', 'when']} empty=""
            actions={(i) => (
              <span className="row" style={{ gap: 6, justifyContent: 'flex-end' }}>
                <Link className="btn small" to={`/items/${i.eid}?do=verify`}>
                  <IconScale /> Verify
                </Link>
                <Link className="btn small" to={`/items/${i.eid}/report`}>
                  <IconPrint /> Report
                </Link>
              </span>
            )} />
        </section>
      ))}
      {cases.length === 0 && <div className="empty">No evidence has been registered yet.</div>}
    </div>
  );
}

function AdminDesk({ all, todo, people, stats, log, err, name, tagline }: {
  all: ItemSummary[]; todo: Draft[]; people: Record<string, User>; stats: Stats | null; log: LogEntry[] | null; err: ReactNode; name: string; tagline: string;
}) {
  const committee = usePoll(() => api.get<CommitteeView>('/committee'), 5000);
  const byType = useMemo(() => {
    const m = new Map<string, number>();
    all.forEach((i) => m.set(i.evidence_type || 'Other', (m.get(i.evidence_type || 'Other') ?? 0) + 1));
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [all]);
  const byHolder = useMemo(() => {
    const m = new Map<string, number>();
    all.forEach((i) => m.set(i.holder, (m.get(i.holder) ?? 0) + 1));
    return [...m.entries()].sort((a, b) => b[1] - a[1]);
  }, [all]);
  const max = Math.max(1, ...byType.map(([, n]) => n));
  const c = committee.data;
  return (
    <div className="page">
      <DeskHead eyebrow="Lab overview" title={`Welcome, ${name}`} tagline={tagline} action={<Link className="btn" to="/users">People & keys</Link>} />
      {err}
      {stats && (
        <Tiles tiles={[
          { n: stats.items, label: `Items · ${stats.cases} cases` },
          { n: Object.keys(people).length, label: 'Certified people' },
          { n: stats.sealed, label: 'Sealed records', tone: 'ok' },
          { n: stats.refused, label: 'Refused attempts', tone: stats.refused ? 'hot' : '' },
          { n: `${stats.attestors_up}/${stats.n}`, label: 'Attestors online', tone: stats.attestors_up >= stats.t ? 'ok' : 'bad' },
        ]} />
      )}
      <div className="cols-2">
        <section className="card">
          <div className="card-head">
            <h2>Attestation committee</h2>
            <Link to="/committee" className="small">
              Manage →
            </Link>
          </div>
          {c && (
            <div className="ring-wrap" style={{ gridTemplateColumns: 'minmax(0, 260px) 1fr' }}>
              <CommitteeRing nodes={c.attestors.map((a) => ({ id: a.id, name: a.name, up: a.online && !a.paused }))} t={c.t} />
              <dl className="kv">
                <dt>Threshold</dt>
                <dd>
                  {c.t} of {c.n}
                </dd>
                <dt>Key period</dt>
                <dd>P{c.period}</dd>
                <dt>Seal</dt>
                <dd>ML-DSA-44, threshold</dd>
                <dt>Anchors</dt>
                <dd>SLH-DSA</dd>
              </dl>
            </div>
          )}
        </section>
        <section className="card">
          <h2>Evidence by type</h2>
          <div className="stack">
            {byType.map(([t, n]) => (
              <div key={t} className="bar-row">
                <span className="bar-label">
                  <span style={{ width: 16, height: 16, display: 'inline-flex', color: 'var(--tape)' }}>
                    <EvidenceIcon type={t} />
                  </span>
                  {t}
                </span>
                <span className="bar">
                  <i style={{ width: `${(n / max) * 100}%` }} />
                </span>
                <b className="num">{n}</b>
              </div>
            ))}
            {byType.length === 0 && <div className="empty">No evidence yet.</div>}
          </div>
          <h2 style={{ marginTop: 6 }}>Who holds what</h2>
          <div className="stack small">
            {byHolder.map(([u, n]) => (
              <div key={u} className="spread">
                <Person id={u} map={people} />
                <span className="badge">{n} item(s)</span>
              </div>
            ))}
          </div>
        </section>
      </div>
      <Inbox todo={todo} people={people} />
      <div className="cols-2">
        <section className="card">
          <h2>Hash lookup</h2>
          <HashLookup />
        </section>
        <LiveLog log={log} />
      </div>
    </div>
  );
}
