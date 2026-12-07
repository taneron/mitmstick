// Tiny helpers for the looping diagrams.
//
// Every animated element on a diagram shares one period. An element's keyframes are written in its
// own local time (0 = the moment its event starts) and the element gets a negative delay, so all
// elements stay locked to the same clock and the loop wraps seamlessly.

export type Pt = readonly [number, number];
export type Frame = readonly [t: number, css: string];

const pct = (t: number, period: number) => `${+((t / period) * 100).toFixed(3)}%`;

/** @keyframes from [seconds, declarations] pairs. Missing 0% / 100% are filled with the end frames. */
export function keyframes(name: string, period: number, frames: Frame[]): string {
  const f = [...frames].sort((a, b) => a[0] - b[0]);
  if (f[0][0] > 0) f.unshift([0, f[0][1]]);
  if (f[f.length - 1][0] < period) f.push([period, f[f.length - 1][1]]);
  return `@keyframes ${name}{${f.map(([t, css]) => `${pct(t, period)}{${css}}`).join("")}}`;
}

/** Negative delay that places local time 0 at `start` seconds into the shared loop. */
export const delay = (start: number, period: number) => `${(((start % period) + period) % period) - period}s`;

const dist = (a: Pt, b: Pt) => Math.hypot(b[0] - a[0], b[1] - a[1]);

/** Arrival time (seconds) at each point of a polyline travelled at `speed` px/s. */
export function timings(points: readonly Pt[], speed: number): number[] {
  const out = [0];
  for (let i = 1; i < points.length; i++) out.push(out[i - 1] + dist(points[i - 1], points[i]) / speed);
  return out;
}

/** Frames that move an element along a polyline (as a translate from its origin), then hide it. */
export function travel(points: readonly Pt[], speed: number, opts: { fade?: number; extra?: string } = {}): Frame[] {
  const ts = timings(points, speed);
  const end = ts[ts.length - 1];
  const fade = opts.fade ?? 0.25;
  const at = (p: Pt) => `transform:translate(${p[0]}px,${p[1]}px);`;
  const [x0, y0] = points[0];
  const last = points[points.length - 1];
  return [
    [0, `${at(points[0])}opacity:0;`],
    [0.06, `${at(points[0])}opacity:1;`],
    ...points.slice(1).map((p, i): Frame => [ts[i + 1], `${at(p)}opacity:1;${opts.extra ?? ""}`]),
    [end + fade, `${at(last)}opacity:0;`],
    [end + fade + 0.01, `transform:translate(${x0}px,${y0}px);opacity:0;`],
  ];
}
