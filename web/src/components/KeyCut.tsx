// A pixel texture shaped like the cuts on a key blade. The profile is seeded by
// a name, so every secret gets its own "bitting" and the same secret always
// looks the same. Purely decorative: aria-hidden, no text.
//
// Hovering the card the texture sits in makes it shimmer: every cell gets its
// own duration, and a delay that grows from right to left, so a wave runs
// across the blade. Faint "ghost" cells light up only while it moves.

import { memo, useMemo, type CSSProperties } from "react";
import s from "./KeyCut.module.css";

function seeded(name: string) {
  let h = 2166136261;
  for (const ch of name) h = Math.imul(h ^ ch.charCodeAt(0), 16777619);
  return () => {
    h = (h + 0x6d2b79f5) | 0;
    let t = Math.imul(h ^ (h >>> 15), 1 | h);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const COLS = 28;
const ROWS = 10;
const CELL = 6;
const GAP = 2;

export const KeyCut = memo(function KeyCut({ seed, className }: { seed: string; className?: string }) {
  const cells = useMemo(() => {
    const rnd = seeded(seed);
    // Key bitting: pins of 3 columns at one of 6 depths, joined by 1-column ramps.
    const depth: number[] = [];
    let prev = 2;
    while (depth.length < COLS) {
      const d = 2 + Math.floor(rnd() * 7);
      depth.push(Math.round((prev + d) / 2));
      depth.push(d, d, d);
      prev = d;
    }
    const out: Array<{ x: number; y: number; o: number; d: number; t: number }> = [];
    const timing = (c: number) => ({
      d: Math.round(((COLS - 1 - c) * 0.045 + rnd() * 0.35) * 100) / 100,
      t: Math.round((1.1 + rnd() * 0.9) * 100) / 100,
    });
    for (let c = 0; c < COLS; c++) {
      const reach = c / (COLS - 1); // 0 at the left edge, 1 at the right
      for (let r = 0; r < ROWS; r++) {
        const inCut = r < depth[c]!;
        const roll = rnd();
        // Cells inside the cut are dense, stray cells outside are sparse; both thin out to the left.
        const keep = inCut ? roll < 0.25 + reach * 0.55 : roll < reach * reach * 0.14;
        if (!keep) {
          if (reach > 0.3 && rnd() < 0.3) out.push({ x: c * (CELL + GAP), y: r * (CELL + GAP), o: 0.015, ...timing(c) });
          continue;
        }
        const fade = Math.pow(reach, 2.2) * (1 - (r / ROWS) * 0.6);
        const o = Math.min(0.9, (inCut ? 0.07 : 0.04) + fade * (inCut ? 0.6 : 0.2) + rnd() * 0.06);
        out.push({ x: c * (CELL + GAP), y: r * (CELL + GAP), o: Math.round(o * 100) / 100, ...timing(c) });
      }
    }
    return out;
  }, [seed]);

  const w = COLS * (CELL + GAP) - GAP;
  const h = ROWS * (CELL + GAP) - GAP;
  return (
    <svg className={`${s.cut} ${className ?? ""}`} width={w} height={h} viewBox={`0 0 ${w} ${h}`} aria-hidden>
      {cells.map((c) => (
        <rect key={`${c.x}.${c.y}`} x={c.x} y={c.y} width={CELL} height={CELL} fill="currentColor"
          style={{ "--o": c.o, "--d": `${c.d}s`, "--t": `${c.t}s` } as CSSProperties} />
      ))}
    </svg>
  );
});
