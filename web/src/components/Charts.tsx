// Small SVG charts for the Evaluation page. Series colours are --viz-1..4 in styles.css.
import { useRef, useState, type ReactNode } from 'react';

export type Tip = { x: number; y: number; body: ReactNode } | null;

function useTip() {
  const box = useRef<HTMLDivElement>(null);
  const [tip, setTip] = useState<Tip>(null);
  const show = (e: React.MouseEvent, body: ReactNode) => {
    const r = box.current?.getBoundingClientRect();
    if (!r) return;
    setTip({ x: e.clientX - r.left, y: e.clientY - r.top, body });
  };
  const hide = () => setTip(null);
  const layer = tip && (
    <div className="viz-tip" style={{ left: Math.min(tip.x + 14, (box.current?.clientWidth ?? 600) - 220), top: tip.y + 14 }}>
      {tip.body}
    </div>
  );
  return { box, show, hide, layer };
}

export function Legend({ items }: { items: { label: string; slot: number; dashed?: boolean }[] }) {
  return (
    <div className="viz-legend">
      {items.map((i) => (
        <span key={i.label}>
          <svg width="18" height="10" aria-hidden="true">
            {i.dashed ? (
              <line x1="1" x2="17" y1="5" y2="5" stroke={`var(--viz-${i.slot})`} strokeWidth="2" strokeDasharray="4 3" />
            ) : (
              <circle cx="9" cy="5" r="4.5" fill={`var(--viz-${i.slot})`} />
            )}
          </svg>
          {i.label}
        </span>
      ))}
    </div>
  );
}

const niceMax = (v: number) => {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 1.25, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10]) if (m * p >= v) return m * p;
  return 10 * p;
};
const ticks = (max: number, n = 4) => Array.from({ length: n + 1 }, (_, i) => (max / n) * i);
const fmt = (v: number) => (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2).replace(/0$/, ''));
export const size = (b: number) =>
  b < 1024 ? `${b} B` : b < 1048576 ? `${(b / 1024).toFixed(1)} KB` : `${(b / 1048576).toFixed(1)} MB`;

/** Scatter (log x = file size), one or two series; series 2 can be drawn as a dashed line through its points. */
export function SizeScatter({
  points,
  series,
  yLabel,
  height = 280,
  width = 720,
}: {
  points: { x: number; y: number; s: number; label: string; detail: string }[];
  series: { slot: number; name: string; line?: boolean }[];
  yLabel: string;
  height?: number;
  width?: number;
}) {
  const { box, show, hide, layer } = useTip();
  const W = width, H = height, L = 56, R = 16, T = 14, B = 42;
  if (!points.length) return <div className="empty">No measurements yet.</div>;
  const xs = points.map((p) => p.x);
  const lx0 = Math.floor(Math.log10(Math.max(1, Math.min(...xs)))), lx1 = Math.ceil(Math.log10(Math.max(...xs)));
  const ymax = niceMax(Math.max(...points.map((p) => p.y)) * 1.05);
  const X = (v: number) => L + ((Math.log10(Math.max(1, v)) - lx0) / Math.max(1e-9, lx1 - lx0)) * (W - L - R);
  const Y = (v: number) => T + (1 - v / ymax) * (H - T - B);
  const decades = Array.from({ length: lx1 - lx0 + 1 }, (_, i) => lx0 + i);
  const unit = (d: number) => (d < 3 ? `${Math.pow(10, d)} B` : d < 6 ? `${Math.pow(10, d - 3)} KB` : `${Math.pow(10, d - 6)} MB`);
  return (
    <div className="viz" ref={box}>
      {series.length > 1 && <Legend items={series.map((s) => ({ label: s.name, slot: s.slot, dashed: s.line }))} />}
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label={`${yLabel} against file size`}>
        {ticks(ymax).map((t) => (
          <g key={t}>
            <line x1={L} x2={W - R} y1={Y(t)} y2={Y(t)} className="viz-grid" />
            <text x={L - 8} y={Y(t) + 4} textAnchor="end" className="viz-axis">{fmt(t)}</text>
          </g>
        ))}
        {decades.map((d) => (
          <text key={d} x={X(Math.pow(10, d))} y={H - B + 18} textAnchor="middle" className="viz-axis">{unit(d)}</text>
        ))}
        <text x={L + (W - L - R) / 2} y={H - 6} textAnchor="middle" className="viz-axis">File size (log scale)</text>
        <text x={14} y={T + (H - T - B) / 2} textAnchor="middle" className="viz-axis" transform={`rotate(-90 14 ${T + (H - T - B) / 2})`}>{yLabel}</text>
        {series.filter((s) => s.line).map((s) => {
          const pts = points.filter((p) => p.s === s.slot).sort((a, b) => a.x - b.x);
          return <path key={s.slot} d={pts.map((p, i) => `${i ? 'L' : 'M'}${X(p.x)},${Y(p.y)}`).join('')} fill="none" stroke={`var(--viz-${s.slot})`} strokeWidth="2" strokeDasharray="5 4" />;
        })}
        {points.map((p, i) => (
          <g key={i}>
            <circle cx={X(p.x)} cy={Y(p.y)} r="5" fill={`var(--viz-${p.s})`} stroke="var(--surface)" strokeWidth="2" />
            <circle cx={X(p.x)} cy={Y(p.y)} r="11" fill="transparent" onMouseMove={(e) => show(e, <><b>{p.label}</b><span>{p.detail}</span></>)} onMouseLeave={hide} />
          </g>
        ))}
      </svg>
      {layer}
    </div>
  );
}

/** Horizontal stacked bars: one row per group, segments in fixed slot order. */
export function StackedBars({
  rows,
  segments,
  unit = 'ms',
  width = 720,
}: {
  rows: { label: string; values: number[] }[];
  segments: { name: string; slot: number }[];
  unit?: string;
  width?: number;
}) {
  const { box, show, hide, layer } = useTip();
  const W = width, L = 84, R = 64, rowH = 30, T = 4;
  const H = T + rows.length * rowH + 26;
  const max = niceMax(Math.max(...rows.map((r) => r.values.reduce((a, b) => a + b, 0)), 1));
  const X = (v: number) => (v / max) * (W - L - R);
  return (
    <div className="viz" ref={box}>
      <Legend items={segments.map((s) => ({ label: s.name, slot: s.slot }))} />
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Time split by stage">
        {ticks(max).map((t) => (
          <g key={t}>
            <line x1={L + X(t)} x2={L + X(t)} y1={T} y2={H - 22} className="viz-grid" />
            <text x={L + X(t)} y={H - 6} textAnchor="middle" className="viz-axis">{fmt(t)}</text>
          </g>
        ))}
        {rows.map((r, i) => {
          let acc = 0;
          const y = T + i * rowH + 6;
          const total = r.values.reduce((a, b) => a + b, 0);
          return (
            <g key={r.label}>
              <text x={L - 10} y={y + 13} textAnchor="end" className="viz-label">{r.label}</text>
              {r.values.map((v, k) => {
                const x = L + X(acc);
                acc += v;
                const w = Math.max(0, X(v) - 2);
                return (
                  <rect key={k} x={x} y={y} width={w} height={18} rx={k === r.values.length - 1 ? 4 : 0} fill={`var(--viz-${segments[k].slot})`}
                    onMouseMove={(e) => show(e, <><b>{r.label}: {segments[k].name}</b><span>{fmt(v)} {unit} of {fmt(total)} {unit}</span></>)} onMouseLeave={hide} />
                );
              })}
              <text x={L + X(total) + 8} y={y + 13} className="viz-value">{fmt(total)} {unit}</text>
            </g>
          );
        })}
      </svg>
      {layer}
    </div>
  );
}

/** Line chart over runs (x = run order). */
export function RunLines({
  runs,
  series,
  width = 720,
}: {
  runs: { label: string; detail?: string; values: (number | null)[] }[];
  series: { name: string; slot: number }[];
  width?: number;
}) {
  const { box, show, hide, layer } = useTip();
  const W = width, H = 240, L = 56, R = 20, T = 12, B = 34;
  const all = runs.flatMap((r) => r.values.filter((v): v is number => v != null));
  const ymax = niceMax(Math.max(...all, 1) * 1.1);
  const X = (i: number) => L + (runs.length === 1 ? (W - L - R) / 2 : (i / (runs.length - 1)) * (W - L - R));
  const Y = (v: number) => T + (1 - v / ymax) * (H - T - B);
  return (
    <div className="viz" ref={box}>
      <Legend items={series.map((s) => ({ label: s.name, slot: s.slot }))} />
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Median times per evaluation run">
        {ticks(ymax).map((t) => (
          <g key={t}>
            <line x1={L} x2={W - R} y1={Y(t)} y2={Y(t)} className="viz-grid" />
            <text x={L - 8} y={Y(t) + 4} textAnchor="end" className="viz-axis">{fmt(t)}</text>
          </g>
        ))}
        {runs.map((r, i) => (
          <text key={i} x={X(i)} y={H - 12} textAnchor="middle" className="viz-axis">{r.label}</text>
        ))}
        {series.map((s, k) => {
          const pts = runs.map((r, i) => [i, r.values[k]] as const).filter((p) => p[1] != null) as [number, number][];
          return (
            <g key={s.name}>
              <path d={pts.map(([i, v], j) => `${j ? 'L' : 'M'}${X(i)},${Y(v)}`).join('')} fill="none" stroke={`var(--viz-${s.slot})`} strokeWidth="2" />
              {pts.map(([i, v]) => (
                <g key={i}>
                  <circle cx={X(i)} cy={Y(v)} r="4.5" fill={`var(--viz-${s.slot})`} stroke="var(--surface)" strokeWidth="2" />
                  <circle cx={X(i)} cy={Y(v)} r="11" fill="transparent" onMouseMove={(e) => show(e, <><b>{runs[i].label}{runs[i].detail ? ` · ${runs[i].detail}` : ''}</b><span>{s.name}: {fmt(v)} ms</span></>)} onMouseLeave={hide} />
                </g>
              ))}
            </g>
          );
        })}
      </svg>
      {layer}
    </div>
  );
}
