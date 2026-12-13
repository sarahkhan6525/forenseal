// Forensic visual elements: hash barcode, evidence tag, committee seal stamp, committee ring.
import type { ReactNode } from 'react';
import type { Digest } from '../api';
import { EvidenceIcon } from './icons';

/** Barcode from the SHA3-256 fingerprint: each hex digit sets one bar width. */
export function HashBarcode({ hex, height = 54 }: { hex: string; height?: number }) {
  const bars: { x: number; w: number }[] = [];
  let x = 0;
  for (const ch of hex.slice(0, 64)) {
    const v = parseInt(ch, 16);
    const w = 1 + (v % 3);
    bars.push({ x, w });
    x += w + 1 + ((v >> 2) % 2);
  }
  return (
    <div className="barcode" title={`SHA3-256 ${hex}`}>
      <svg width={x} height={height} viewBox={`0 0 ${x} ${height}`} role="img" aria-label="Visual fingerprint of the evidence file">
        <rect x="-4" y="-4" width={x + 8} height={height + 8} fill="#f3f7fb" />
        {bars.map((b, i) => (
          <rect key={i} x={b.x} y="0" width={b.w} height={height} fill="#0b1016" />
        ))}
      </svg>
      <small>{hex.slice(0, 8).toUpperCase()} … {hex.slice(-8).toUpperCase()}</small>
    </div>
  );
}

export function EvidenceTag({
  eid, title, type, fields, digest, extra,
}: { eid: string; title: string; type: string; fields: [string, ReactNode][]; digest: Digest; extra?: ReactNode }) {
  return (
    <section className="tag" aria-label="Evidence tag">
      <div className="tag-tape" />
      <div className="tag-body">
        <div>
          <div className="row" style={{ gap: 8 }}>
            <span style={{ width: 22, height: 22, color: 'var(--tape)', display: 'inline-flex' }}>
              <EvidenceIcon type={type} />
            </span>
            <span className="tag-id">{eid}</span>
            <span className="badge">{type || 'Evidence'}</span>
          </div>
          <div className="tag-title">{title}</div>
          <div className="tag-fields">
            {fields.map(([k, v]) => (
              <div key={k}>
                <span>{k}</span>
                <b>{v || '—'}</b>
              </div>
            ))}
          </div>
          {extra}
        </div>
        <HashBarcode hex={digest.sha3_256} />
      </div>
    </section>
  );
}

/** Circular committee seal: one tick per attestor, filled for the ones that signed. */
export function SealStamp({ signers, n, period, ok = true, fresh = false }: { signers: number[]; n: number; period: number; ok?: boolean; fresh?: boolean }) {
  const color = ok ? 'var(--seal)' : 'var(--alert)';
  const ticks = Array.from({ length: n }, (_, i) => {
    // Offset by half a step so no tick sits level with the text in the middle.
    const a = ((i + 0.5) / n) * 2 * Math.PI - Math.PI / 2;
    return { i, x: 41 + Math.cos(a) * 30, y: 41 + Math.sin(a) * 30 };
  });
  return (
    <svg className={`stamp ${fresh ? 'fresh' : ''}`} viewBox="0 0 82 82" role="img" aria-label={`Sealed by ${signers.length} of ${n} attestors, key period ${period}`}>
      <circle cx="41" cy="41" r="38" style={{ fill: 'none', stroke: color }} strokeWidth="2" strokeDasharray="3 2" opacity="0.8" />
      <circle cx="41" cy="41" r="22" style={{ fill: 'none', stroke: color }} strokeWidth="1.5" />
      {ticks.map((t) => (
        <circle key={t.i} cx={t.x} cy={t.y} r="4.2" style={{ fill: signers.includes(t.i) ? color : 'none', stroke: color }} strokeWidth="1.4" />
      ))}
      <text x="41" y="39" textAnchor="middle" style={{ fill: color, font: '700 10px var(--mono)' }}>
        {ok ? 'SEALED' : 'VOID'}
      </text>
      <text x="41" y="51" textAnchor="middle" style={{ fill: color, font: '600 8px var(--mono)' }}>
        {signers.length}/{n} · P{period}
      </text>
    </svg>
  );
}

type RingNode = { id: number; name: string; up: boolean };

/** The committee as a ring of keyholders around the threshold lock. */
export function CommitteeRing({ nodes, t }: { nodes: RingNode[]; t: number }) {
  const up = nodes.filter((n) => n.up).length;
  const lock = up >= t ? 'var(--seal)' : 'var(--alert)';
  const cx = 150, cy = 140, r = 96;
  const pos = nodes.map((n, i) => {
    const a = (i / nodes.length) * 2 * Math.PI - Math.PI / 2;
    return { ...n, x: cx + Math.cos(a) * r, y: cy + Math.sin(a) * r };
  });
  return (
    <svg viewBox="0 0 300 290" width="100%" style={{ maxWidth: 300 }} role="img" aria-label={`${up} of ${nodes.length} attestors available, ${t} needed`}>
      {pos.map((p) => (
        <line key={`l${p.id}`} x1={cx} y1={cy} x2={p.x} y2={p.y} style={{ stroke: p.up ? 'var(--seal)' : 'var(--line-strong)' }} strokeWidth="1.5" strokeDasharray={p.up ? undefined : '4 4'} />
      ))}
      <circle cx={cx} cy={cy} r="38" style={{ fill: 'var(--bench)', stroke: lock }} strokeWidth="2" />
      <path d={`M${cx - 10} ${cy - 4}v-6a10 10 0 0120 0v6`} style={{ fill: 'none', stroke: lock }} strokeWidth="2" />
      <rect x={cx - 14} y={cy - 4} width="28" height="20" rx="3" style={{ fill: 'none', stroke: lock }} strokeWidth="2" />
      <text x={cx} y={cy + 33} textAnchor="middle" style={{ fill: 'var(--ink)', font: '700 11px var(--mono)' }}>
        {t} OF {nodes.length}
      </text>
      {pos.map((p) => (
        <g key={p.id}>
          <circle cx={p.x} cy={p.y} r="20" style={{ fill: 'var(--surface)', stroke: p.up ? 'var(--seal)' : 'var(--faint)' }} strokeWidth="2" />
          <text x={p.x} y={p.y + 4} textAnchor="middle" style={{ fill: p.up ? 'var(--seal)' : 'var(--muted)', font: '700 12px var(--mono)' }}>
            A{p.id}
          </text>
          <text x={p.x} y={p.y + (p.y > cy ? 36 : -28)} textAnchor="middle" style={{ fill: 'var(--muted)', font: '500 10px var(--sans)' }}>
            {p.name}
          </text>
        </g>
      ))}
    </svg>
  );
}
