// Animated canvas background (lattice, moving packets, 3-of-4 seals, hash digits).
// Draws one still frame when "reduce motion" is on or the sidebar switch is off.
import { useEffect, useRef, useState } from 'react';

const KEY = 'pqcoc.motion';
export const MOTION_EVENT = 'pqcoc-motion';

export function motionEnabled(): boolean {
  try {
    return localStorage.getItem(KEY) !== 'off';
  } catch {
    return true;
  }
}

export function setMotionEnabled(on: boolean) {
  try {
    localStorage.setItem(KEY, on ? 'on' : 'off');
  } catch {
    /* ignore */
  }
  window.dispatchEvent(new Event(MOTION_EVENT));
}

type RGB = [number, number, number];
type Palette = { tape: RGB; seal: RGB; info: RGB; ink: RGB; light: boolean };
type Node = { bx: number; by: number; ph: number; amp: number; x: number; y: number; glow: number; nb: number[] };
type Packet = { path: number[]; seg: number; t: number; speed: number; col: RGB; trail: { x: number; y: number }[]; done: boolean };
type Ripple = { x: number; y: number; t: number; col: RGB; lit: number };
type Column = { x: number; y: number; speed: number; chars: string[]; size: number; next: number };

const HEX = '0123456789abcdef';

function hexToRgb(v: string, fb: RGB): RGB {
  const m = v.trim().match(/^#([0-9a-f]{6})$/i);
  if (!m) return fb;
  const n = parseInt(m[1], 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function readPalette(): Palette {
  const cs = getComputedStyle(document.documentElement);
  const light = document.documentElement.dataset.theme === 'light';
  return {
    tape: hexToRgb(cs.getPropertyValue('--tape'), [242, 179, 61]),
    seal: hexToRgb(cs.getPropertyValue('--seal'), [52, 211, 158]),
    info: hexToRgb(cs.getPropertyValue('--info'), [108, 180, 255]),
    ink: hexToRgb(cs.getPropertyValue('--muted'), [135, 151, 171]),
    light,
  };
}

const rgba = (c: RGB, a: number) => `rgba(${c[0]},${c[1]},${c[2]},${a})`;

export default function MotionBackdrop() {
  const ref = useRef<HTMLCanvasElement>(null);
  const [on, setOn] = useState(motionEnabled());

  useEffect(() => {
    const f = () => setOn(motionEnabled());
    window.addEventListener(MOTION_EVENT, f);
    return () => window.removeEventListener(MOTION_EVENT, f);
  }, []);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');
    let still = reduce.matches || !on;

    let W = 0, H = 0, dpr = 1;
    let nodes: Node[] = [];
    let cols: Column[] = [];
    let packets: Packet[] = [];
    let ripples: Ripple[] = [];
    let pal = readPalette();
    let spacing = 120;
    let gw = 0, gh = 0;
    const mouse = { x: -9999, y: -9999 };
    let raf = 0;
    let last = performance.now();
    let spawnAt = 0;
    let lite = false; // switched on automatically if the computer struggles
    let slow = 0;
    const t0 = performance.now();

    const build = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      W = window.innerWidth;
      H = window.innerHeight;
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      canvas.style.width = W + 'px';
      canvas.style.height = H + 'px';
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      spacing = W < 700 ? 92 : 124;
      const rowH = spacing * 0.866;
      gw = Math.ceil(W / spacing) + 3;
      gh = Math.ceil(H / rowH) + 3;
      nodes = [];
      for (let r = 0; r < gh; r++) {
        for (let c = 0; c < gw; c++) {
          nodes.push({
            bx: (c - 1) * spacing + (r % 2) * spacing * 0.5 + (Math.random() - 0.5) * spacing * 0.28,
            by: (r - 1) * rowH + (Math.random() - 0.5) * spacing * 0.28,
            ph: Math.random() * Math.PI * 2,
            amp: 4 + Math.random() * 7,
            x: 0, y: 0, glow: 0, nb: [],
          });
        }
      }
      // Lattice neighbours: right, lower-left, lower-right (triangular lattice).
      const id = (r: number, c: number) => (r >= 0 && r < gh && c >= 0 && c < gw ? r * gw + c : -1);
      for (let r = 0; r < gh; r++) {
        for (let c = 0; c < gw; c++) {
          const odd = r % 2;
          const cand = [id(r, c + 1), id(r, c - 1), id(r + 1, c - 1 + odd), id(r + 1, c + odd), id(r - 1, c - 1 + odd), id(r - 1, c + odd)];
          nodes[r * gw + c].nb = cand.filter((v) => v >= 0);
        }
      }
      const step = W < 700 ? 110 : 150;
      cols = [];
      for (let x = step * 0.4 + Math.random() * 40; x < W; x += step + Math.random() * 60) {
        cols.push(newColumn(x, true));
      }
      packets = [];
      ripples = [];
    };

    const newColumn = (x: number, scatter: boolean): Column => {
      const len = 8 + Math.floor(Math.random() * 14);
      return {
        x,
        y: scatter ? Math.random() * H : -len * 16,
        speed: 24 + Math.random() * 46,
        chars: Array.from({ length: len }, () => HEX[(Math.random() * 16) | 0]),
        size: 11 + Math.floor(Math.random() * 3),
        next: 0,
      };
    };

    const spawnPacket = () => {
      const visible = nodes.map((n, i) => [n, i] as const).filter(([n]) => n.x > 0 && n.x < W && n.y > 0 && n.y < H);
      if (!visible.length) return;
      let cur = visible[(Math.random() * visible.length) | 0][1];
      const path = [cur];
      const hops = 4 + ((Math.random() * 6) | 0);
      for (let i = 0; i < hops; i++) {
        const nb = nodes[cur].nb.filter((v) => !path.includes(v));
        if (!nb.length) break;
        cur = nb[(Math.random() * nb.length) | 0];
        path.push(cur);
      }
      if (path.length < 3) return;
      const r = Math.random();
      const col = r < 0.45 ? pal.tape : r < 0.8 ? pal.seal : pal.info;
      packets.push({ path, seg: 0, t: 0, speed: 1.6 + Math.random() * 1.4, col, trail: [], done: false });
    };

    const drawSeal = (rp: Ripple, a: number) => {
      // Expanding ring plus four arcs: three lit (3-of-4 approvals), one dark.
      const k = rp.t;
      const R = 10 + k * 46;
      ctx.lineWidth = 1.4;
      ctx.strokeStyle = rgba(rp.col, a * (1 - k) * 0.9);
      ctx.beginPath();
      ctx.arc(rp.x, rp.y, R, 0, Math.PI * 2);
      ctx.stroke();
      const r2 = 9 + Math.min(1, k * 3) * 9;
      const rot = k * 1.6;
      for (let i = 0; i < 4; i++) {
        const lit = i < rp.lit;
        ctx.strokeStyle = lit ? rgba(rp.col, a * (1 - k) * 1.1) : rgba(pal.ink, a * (1 - k) * 0.5);
        ctx.lineWidth = lit ? 2.4 : 1.2;
        ctx.beginPath();
        ctx.arc(rp.x, rp.y, r2, rot + i * (Math.PI / 2) + 0.18, rot + (i + 1) * (Math.PI / 2) - 0.18);
        ctx.stroke();
      }
      ctx.fillStyle = rgba(rp.col, a * (1 - k) * 0.9);
      ctx.beginPath();
      for (let i = 0; i < 6; i++) {
        const ang = Math.PI / 6 + (i * Math.PI) / 3;
        const px = rp.x + Math.cos(ang) * 4.2, py = rp.y + Math.sin(ang) * 4.2;
        if (i) ctx.lineTo(px, py); else ctx.moveTo(px, py);
      }
      ctx.closePath();
      ctx.fill();
    };

    const frame = (now: number) => {
      const dt = Math.max(0, Math.min(0.05, (now - last) / 1000));
      last = now;
      if (!still && !lite) {
        slow = dt > 0.034 ? slow + dt : Math.max(0, slow - dt * 0.5);
        if (slow > 3) lite = true;
      }
      const t = (now - t0) / 1000;
      const A = pal.light ? 0.72 : 1; // overall strength per theme
      ctx.clearRect(0, 0, W, H);

      const glows: [RGB, number, number, number][] = [
        [pal.tape, W * (0.25 + 0.12 * Math.sin(t * 0.07)), H * (0.3 + 0.15 * Math.cos(t * 0.05)), Math.max(W, H) * 0.45],
        [pal.seal, W * (0.78 + 0.1 * Math.cos(t * 0.06)), H * (0.72 + 0.12 * Math.sin(t * 0.08)), Math.max(W, H) * 0.42],
        [pal.info, W * (0.6 + 0.2 * Math.sin(t * 0.04 + 2)), H * (0.15 + 0.1 * Math.sin(t * 0.09)), Math.max(W, H) * 0.3],
      ];
      if (!lite) for (const [c, x, y, r] of glows) {
        const g = ctx.createRadialGradient(x, y, 0, x, y, r);
        g.addColorStop(0, rgba(c, 0.075 * A));
        g.addColorStop(1, rgba(c, 0));
        ctx.fillStyle = g;
        ctx.fillRect(0, 0, W, H);
      }

      // Lattice positions: whole lattice drifts diagonally and wraps.
      const rowH = spacing * 0.866;
      const spanX = gw * spacing, spanY = gh * rowH;
      const dx = (t * 7) % spacing, dy = (t * 4) % (rowH * 2);
      const beamY = ((t % 11) / 11) * (H + 240) - 120;
      for (const n of nodes) {
        let x = n.bx + dx + Math.sin(t * 0.6 + n.ph) * n.amp;
        let y = n.by + dy + Math.cos(t * 0.5 + n.ph * 1.3) * n.amp;
        if (x > spanX - spacing) x -= spanX;
        if (y > spanY - rowH) y -= spanY;
        // Gentle push away from the pointer.
        const mx = x - mouse.x, my = y - mouse.y;
        const md = Math.hypot(mx, my);
        let g = 0;
        if (md < 170) {
          const f = (1 - md / 170);
          x += (mx / (md || 1)) * f * 18;
          y += (my / (md || 1)) * f * 18;
          g = f;
        }
        const bd = Math.abs(y - beamY);
        if (bd < 70) g = Math.max(g, 1 - bd / 70);
        n.x = x;
        n.y = y;
        n.glow += (g - n.glow) * Math.min(1, dt * 6);
      }

      ctx.lineWidth = 1;
      const maxD = spacing * 1.45;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (const j of a.nb) {
          if (j < i) continue;
          const b = nodes[j];
          const d = Math.hypot(a.x - b.x, a.y - b.y);
          if (d > maxD) continue;
          const glow = (a.glow + b.glow) / 2;
          ctx.strokeStyle = glow > 0.05 ? rgba(pal.tape, (0.05 + glow * 0.22) * A) : rgba(pal.ink, 0.09 * A);
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.stroke();
        }
      }
      for (const n of nodes) {
        const r = 1.3 + Math.max(0, Math.min(1, n.glow)) * 1.8;
        ctx.fillStyle = n.glow > 0.05 ? rgba(pal.tape, (0.25 + n.glow * 0.6) * A) : rgba(pal.ink, 0.22 * A);
        ctx.beginPath();
        ctx.arc(n.x, n.y, r, 0, Math.PI * 2);
        ctx.fill();
      }

      if (mouse.x > -999) {
        for (const n of nodes) {
          const d = Math.hypot(n.x - mouse.x, n.y - mouse.y);
          if (d < 150) {
            ctx.strokeStyle = rgba(pal.info, (1 - d / 150) * 0.28 * A);
            ctx.beginPath();
            ctx.moveTo(mouse.x, mouse.y);
            ctx.lineTo(n.x, n.y);
            ctx.stroke();
          }
        }
      }

      const bg = ctx.createLinearGradient(0, beamY - 70, 0, beamY + 70);
      bg.addColorStop(0, rgba(pal.tape, 0));
      bg.addColorStop(0.5, rgba(pal.tape, 0.06 * A));
      bg.addColorStop(1, rgba(pal.tape, 0));
      ctx.fillStyle = bg;
      ctx.fillRect(0, beamY - 70, W, 140);
      ctx.fillStyle = rgba(pal.tape, 0.22 * A);
      ctx.fillRect(0, beamY, W, 1);

      ctx.textAlign = 'center';
      for (let ci = 0; ci < cols.length; ci++) {
        const c = cols[ci];
        c.y += c.speed * dt;
        c.next -= dt;
        if (c.next <= 0) {
          c.chars[(Math.random() * c.chars.length) | 0] = HEX[(Math.random() * 16) | 0];
          c.next = 0.08 + Math.random() * 0.2;
        }
        ctx.font = `500 ${c.size}px 'JetBrains Mono', ui-monospace, monospace`;
        const lh = c.size + 5;
        for (let k = 0; k < c.chars.length; k++) {
          const y = c.y - k * lh;
          if (y < -20 || y > H + 20) continue;
          const head = k === 0;
          const fade = 1 - k / c.chars.length;
          ctx.fillStyle = head ? rgba(pal.seal, 0.5 * A) : rgba(pal.seal, 0.13 * fade * A);
          ctx.fillText(c.chars[k], c.x, y);
        }
        if (c.y - c.chars.length * lh > H) cols[ci] = newColumn(c.x, false);
      }

      // Quorum ring, bottom-right: 4 attestors circling a lock, dashed outer ring.
      const qx = W - Math.min(220, W * 0.22), qy = H - Math.min(200, H * 0.24), qr = Math.min(120, W * 0.12);
      ctx.save();
      ctx.translate(qx, qy);
      ctx.setLineDash([4, 9]);
      ctx.lineDashOffset = -t * 18;
      ctx.strokeStyle = rgba(pal.tape, 0.16 * A);
      ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.arc(0, 0, qr * 1.35, 0, Math.PI * 2);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.strokeStyle = rgba(pal.seal, 0.14 * A);
      ctx.beginPath();
      ctx.arc(0, 0, qr, 0, Math.PI * 2);
      ctx.stroke();
      const lit = 1 + (Math.floor(t / 1.4) % 4); // counts up 1..4, seal at 3+
      for (let i = 0; i < 4; i++) {
        const ang = t * 0.25 + (i * Math.PI) / 2;
        const ax = Math.cos(ang) * qr, ay = Math.sin(ang) * qr;
        const isLit = i < lit;
        ctx.strokeStyle = rgba(isLit ? pal.seal : pal.ink, (isLit ? 0.32 : 0.14) * A);
        ctx.beginPath();
        ctx.moveTo(0, 0);
        ctx.lineTo(ax, ay);
        ctx.stroke();
        ctx.fillStyle = rgba(isLit ? pal.seal : pal.ink, (isLit ? 0.45 : 0.2) * A);
        ctx.beginPath();
        ctx.arc(ax, ay, 5, 0, Math.PI * 2);
        ctx.fill();
      }
      const sealed = lit >= 3;
      ctx.strokeStyle = rgba(sealed ? pal.seal : pal.tape, (sealed ? 0.45 : 0.25) * A);
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.arc(0, 0, 16 + (sealed ? Math.sin(t * 6) * 1.5 : 0), 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      if (!still && now > spawnAt && packets.length < (W < 700 ? 6 : lite ? 8 : 16)) {
        spawnPacket();
        spawnAt = now + 260 + Math.random() * 520;
      }
      for (const p of packets) {
        if (p.done) continue;
        p.t += dt * p.speed;
        while (p.t >= 1 && !p.done) {
          p.t -= 1;
          p.seg++;
          if (p.seg >= p.path.length - 1) {
            p.done = true;
            const end = nodes[p.path[p.path.length - 1]];
            ripples.push({ x: end.x, y: end.y, t: 0, col: p.col === pal.tape ? pal.seal : p.col, lit: 3 });
          }
        }
        if (p.done) continue;
        const a = nodes[p.path[p.seg]], b = nodes[p.path[p.seg + 1]];
        if (Math.hypot(a.x - b.x, a.y - b.y) > maxD) { p.done = true; continue; }
        const e = p.t < 0.5 ? 2 * p.t * p.t : 1 - Math.pow(-2 * p.t + 2, 2) / 2;
        const x = a.x + (b.x - a.x) * e, y = a.y + (b.y - a.y) * e;
        p.trail.push({ x, y });
        if (p.trail.length > 22) p.trail.shift();
        for (let k = 1; k < p.trail.length; k++) {
          const q0 = p.trail[k - 1], q1 = p.trail[k];
          ctx.strokeStyle = rgba(p.col, (k / p.trail.length) * 0.7 * A);
          ctx.lineWidth = 1 + (k / p.trail.length) * 1.6;
          ctx.beginPath();
          ctx.moveTo(q0.x, q0.y);
          ctx.lineTo(q1.x, q1.y);
          ctx.stroke();
        }
        const g = ctx.createRadialGradient(x, y, 0, x, y, 14);
        g.addColorStop(0, rgba(p.col, 0.85 * A));
        g.addColorStop(1, rgba(p.col, 0));
        ctx.fillStyle = g;
        ctx.beginPath();
        ctx.arc(x, y, 14, 0, Math.PI * 2);
        ctx.fill();
        nodes[p.path[p.seg]].glow = Math.max(nodes[p.path[p.seg]].glow, 0.6);
      }
      packets = packets.filter((p) => !p.done);

      for (const r of ripples) {
        r.t += dt / 1.6;
        drawSeal(r, A);
      }
      ripples = ripples.filter((r) => r.t < 1);

      if (!still) raf = requestAnimationFrame(frame);
    };

    const start = () => {
      cancelAnimationFrame(raf);
      last = performance.now();
      if (still) {
        // One calm frame with a couple of seals so the page still has the look.
        frame(t0 + 4000);
        return;
      }
      raf = requestAnimationFrame(frame);
    };

    const onResize = () => {
      build();
      start();
    };
    const onMove = (e: PointerEvent) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
    };
    const onLeave = () => {
      mouse.x = mouse.y = -9999;
    };
    const onVis = () => {
      if (document.hidden) cancelAnimationFrame(raf);
      else start();
    };
    const onReduce = () => {
      still = reduce.matches || !on;
      start();
    };
    const themeObs = new MutationObserver(() => {
      pal = readPalette();
      if (still) start();
    });
    themeObs.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

    build();
    start();
    window.addEventListener('resize', onResize);
    window.addEventListener('pointermove', onMove, { passive: true });
    document.addEventListener('pointerleave', onLeave);
    document.addEventListener('visibilitychange', onVis);
    reduce.addEventListener('change', onReduce);
    return () => {
      cancelAnimationFrame(raf);
      themeObs.disconnect();
      window.removeEventListener('resize', onResize);
      window.removeEventListener('pointermove', onMove);
      document.removeEventListener('pointerleave', onLeave);
      document.removeEventListener('visibilitychange', onVis);
      reduce.removeEventListener('change', onReduce);
    };
  }, [on]);

  return <canvas ref={ref} className="motion-backdrop" aria-hidden="true" />;
}
