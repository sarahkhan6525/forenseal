// Hidden-data check with carving, marked working copies, and the mark on a marked copy.
import { useEffect, useState, type FormEvent } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { api, type Draft, type ItemDetail, type StegoReport, type User } from '../api';
import { IconCheck, IconExtract, IconStego, IconX } from './icons';
import { ErrorBox, Person, fmtSize } from './ui';

const VERDICT: Record<StegoReport['verdict'], { cls: string; title: string }> = {
  hidden_data: { cls: 'alert', title: 'Hidden data found' },
  suspicious: { cls: 'tape', title: 'Suspicious' },
  custody_mark: { cls: 'seal', title: "Lab's own custody mark only" },
  clean: { cls: 'seal', title: 'No hidden data detected' },
  not_image: { cls: '', title: 'Not an image' },
};

function ChiCurve({ curve }: { curve: number[] }) {
  const W = 320, H = 96, pad = 4;
  const pts = curve.map((p, i) => [pad + ((W - 2 * pad) * (i + 1)) / curve.length, H - pad - (H - 2 * pad) * p]);
  const d = pts.map((p, i) => `${i ? 'L' : 'M'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  return (
    <figure className="stego-fig">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Chi-square probability of embedding along the sample stream">
        <rect x="0" y="0" width={W} height={H} className="fig-bg" />
        <line x1={pad} x2={W - pad} y1={H / 2} y2={H / 2} className="fig-grid" />
        <path d={`${d} L${W - pad},${H - pad} L${pad},${H - pad} Z`} className="fig-area" />
        <path d={d} className="fig-line" />
      </svg>
      <figcaption>
        Chi-square: probability of LSB embedding (0–1) across the first → last pixels. Sequential hiding shows a plateau
        near 1 that drops where the message ends.
      </figcaption>
    </figure>
  );
}

function BandBars({ profile, top }: { profile: number[]; top: number }) {
  const W = 320, H = 96, gap = 2;
  const bw = (W - gap * (profile.length - 1)) / profile.length;
  return (
    <figure className="stego-fig">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="RS-analysis embedding rate per horizontal band, top of image first">
        <rect x="0" y="0" width={W} height={H} className="fig-bg" />
        {profile.map((v, i) => {
          const h = Math.max(1.5, Math.min(1, v) * (H - 6));
          return <rect key={i} x={i * (bw + gap)} y={H - h} width={bw} height={h} rx="1.5" className={i < top ? 'fig-bar hot' : 'fig-bar'} />;
        })}
      </svg>
      <figcaption>RS analysis per horizontal band (top of the image on the left): estimated share of changed LSBs.</figcaption>
    </figure>
  );
}

export function StegoCheck({ item, user, people }: { item: ItemDetail; user: User; people: Record<string, User> }) {
  const nav = useNavigate();
  const [rep, setRep] = useState<StegoReport | null>(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState<unknown>(null);
  const holder = item.holder === user.username;
  const analyst = ['Forensic analyst', 'Lab administrator'].includes(user.role) || user.is_admin;

  useEffect(() => {
    setBusy('Running the hidden-data check…');
    api
      .get<StegoReport>(`/items/${item.eid}/stego-scan`)
      .then(setRep)
      .catch(setError)
      .finally(() => setBusy(''));
  }, [item.eid]);

  const carve = async (method: 'trailing' | 'lsb') => {
    setError(null);
    setBusy('Carving the hidden content…');
    try {
      const d = await api.post<Draft>(`/items/${item.eid}/stego-extract`, { method });
      nav(`/drafts/${d.id}`);
    } catch (e) {
      setError(e);
      setBusy('');
    }
  };

  const v = rep ? VERDICT[rep.verdict] : null;
  return (
    <section className="card stego">
      <div className="card-head">
        <h2>Hidden-data check</h2>
        {rep && <span className="muted small">{rep.tool}</span>}
      </div>
      <ErrorBox error={error} />
      {busy && <div className="callout">{busy}</div>}
      {rep && v && (
        <>
          <div className={`callout ${v.cls}`}>
            <div className="row" style={{ gap: 10, flexWrap: 'nowrap', alignItems: 'flex-start' }}>
              <span className="stego-ico">{rep.verdict === 'hidden_data' || rep.verdict === 'suspicious' ? <IconX /> : <IconCheck />}</span>
              <div>
                <b>{v.title}.</b> {rep.summary}
                {rep.image && (
                  <div className="small muted" style={{ marginTop: 4 }}>
                    {rep.format} · {rep.width}×{rep.height} · {rep.mode} · {fmtSize(rep.size)} · {rep.lossless ? 'lossless' : 'lossy'}
                  </div>
                )}
              </div>
            </div>
          </div>
          {rep.findings.length > 0 && (
            <ul className="stego-findings">
              {rep.findings.map((f, i) => (
                <li key={i} className={`lvl-${f.level}`}>
                  <span className={`badge ${f.level === 'alert' ? 'alert' : f.level === 'warn' ? 'tape' : 'info'}`}>{f.level === 'alert' ? 'Found' : f.level === 'warn' ? 'Check' : 'Note'}</span>
                  <span>{f.text}</span>
                </li>
              ))}
            </ul>
          )}
          {rep.header?.preview && (
            <div className="field">
              <label>Start of the hidden content ({rep.header.stream} LSBs)</label>
              <pre className="signbox stego-preview">{rep.header.preview}</pre>
            </div>
          )}
          {rep.trailing?.preview && (
            <div className="field">
              <label>Start of the appended data</label>
              <pre className="signbox stego-preview">{rep.trailing.preview}</pre>
            </div>
          )}
          {rep.image && (
            <div className="stego-grid">
              {rep.lsb_plane && (
                <figure className="stego-fig">
                  <img src={rep.lsb_plane} alt="Least-significant-bit plane of the image" className="lsb-img" />
                  <figcaption>Least-significant bits only (visual attack). Natural noise looks even; hidden data often shows as a band or block.</figcaption>
                </figure>
              )}
              <div className="stack" style={{ gap: 12 }}>
                {rep.chi_square && <ChiCurve curve={rep.chi_square.curve} />}
                {rep.bands && rep.bands.top_bands > 0 && <BandBars profile={rep.bands.profile} top={rep.bands.top_bands} />}
                {rep.rs && (
                  <dl className="kv small">
                    <dt>RS estimate</dt>
                    <dd className="num">
                      {Object.entries(rep.rs.per_channel)
                        .map(([k, x]) => `${k} ${(x * 100).toFixed(1)} %`)
                        .join(' · ')}
                    </dd>
                  </dl>
                )}
              </div>
            </div>
          )}
          {rep.carvable.length > 0 && (
            <div className="row">
              {holder && analyst ? (
                rep.carvable.map((m) => (
                  <button key={m} className="btn primary" disabled={!!busy} onClick={() => carve(m)}>
                    <IconExtract /> Record {m === 'trailing' ? 'appended data' : 'LSB content'} as extracted file
                  </button>
                ))
              ) : (
                <span className="small muted">
                  The current holder (<Person id={item.holder} map={people} />) can carve this into a sealed extracted file.
                </span>
              )}
            </div>
          )}
        </>
      )}
    </section>
  );
}

export function MarkedCopyForm({ item, user, people }: { item: ItemDetail; user: User; people: Record<string, User> }) {
  const nav = useNavigate();
  const [to, setTo] = useState('');
  const [purpose, setPurpose] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const d = await api.post<Draft>(`/items/${item.eid}/marked-copy`, { to, purpose });
      nav(`/drafts/${d.id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <form className="card" onSubmit={submit}>
      <div className="card-head">
        <h2>Issue a marked working copy</h2>
        <span className="role-icon" style={{ width: 34, height: 34 }}>
          <IconStego />
        </span>
      </div>
      <p className="muted small" style={{ maxWidth: '75ch' }}>
        Forenseal makes a PNG copy of this image with an invisible, encrypted custody mark (release number, this item,
        you, the recipient). The copy becomes a new item, sealed by the committee; the original evidence is not changed.
        If the copy ever turns up elsewhere, <b>Trace a copy</b> shows exactly which release it came from.
      </p>
      <ErrorBox error={error} />
      <div className="form-grid">
        <div className="field">
          <label htmlFor="mto">Issue to</label>
          <select id="mto" required value={to} onChange={(e) => setTo(e.target.value)}>
            <option value="">Choose a person</option>
            {Object.values(people)
              .filter((p) => p.username !== user.username)
              .map((p) => (
                <option key={p.username} value={p.username}>
                  {p.name} ({p.role})
                </option>
              ))}
          </select>
        </div>
        <div className="field">
          <label htmlFor="mpurpose">Purpose</label>
          <input id="mpurpose" type="text" placeholder="Court exhibit, defence disclosure, expert review" value={purpose} onChange={(e) => setPurpose(e.target.value)} />
        </div>
      </div>
      <button className="btn primary" disabled={busy || !to} style={{ width: 'fit-content' }}>
        {busy ? 'Embedding the mark…' : 'Embed mark and continue to signing'}
      </button>
    </form>
  );
}

export function CustodyMarkInfo({ item, people }: { item: ItemDetail; people: Record<string, User> }) {
  const first = item.chain[0];
  if (!first || first.tool?.name !== 'Forenseal custody mark') return null;
  const m = first.meta;
  return (
    <section className="card stego-mark">
      <div className="card-head">
        <h2>Custody mark</h2>
        <span className="badge seal">Release {m.release_id}</span>
      </div>
      <dl className="kv">
        <dt>Issued to</dt>
        <dd>
          <Person id={m.issued_to} map={people} />
        </dd>
        <dt>Issued by</dt>
        <dd>
          <Person id={first.to} map={people} />
        </dd>
        {m.purpose && (
          <>
            <dt>Purpose</dt>
            <dd>{m.purpose}</dd>
          </>
        )}
        <dt>Copy of</dt>
        <dd>
          <Link to={`/items/${first.parents[0]}`} className="mono">
            {first.parents[0]}
          </Link>{' '}
          (original unchanged)
        </dd>
        <dt>Mark</dt>
        <dd className="small">{m.mark}</dd>
      </dl>
      <span className="small muted">This copy's SHA3-256 and SHA-256 are sealed above, so any edit after release is detectable.</span>
    </section>
  );
}
