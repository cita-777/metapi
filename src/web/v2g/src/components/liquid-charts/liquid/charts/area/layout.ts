/*
Liquid Charts by Ojieame · https://liquid.ojieame.design · nathan@ojieame.design

Liquid Charts
Copyright (c) 2026 NATEPAY, LLC. This file is source-available under the Liquid Charts
Source-Available Licence 1.0, not under MIT: https://liquid.ojieame.design/docs/licence

Free to use and change in anything you make, commercial products and client work included, as
long as the Liquid credit stays visible where the charts show it and this notice stays. You may
not redistribute or sell it as a chart library, component library, UI kit, template, registry
or other developer tool.

The notices below, and any later in this file, are kept word for word. The work each one
names keeps its own licence: the MIT notices below apply only to portions derived from the
projects they name, and a font keeps its font licence.

Liquid Charts adaptation. Original foundation: Evil Charts by Gurbinder.
Upstream: ecbd6a5db7b25f9a7e070c02b2ef728c378eeb5c
MIT License

Copyright (c) 2026 Gurbinder

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

Includes shadcn-derived primitives:
MIT License

Copyright (c) 2023 shadcn

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

*/
/**
 * The area family's layout maths: pure functions, no React and no DOM, so every decision the chart
 * makes (stacking, domains, the curve, sampling, the pour's shape, insets, axis labels, which
 * value labels show, where the tooltip goes and which style the data earns) can be unit-tested.
 *
 * Values are read into a `[series][point]` grid. `areaModel` stacks the grid into interfaces in
 * value units; the chart maps them to px for its size, fits a monotone curve through each one and
 * samples it at an even px step. Those samples are what the liquid shader, the SVG edge, the labels
 * and the tooltip all read, so every part of the chart agrees on where the surface is.
 */

import {
  resolveStyle,
  type Density,
  type Measure,
  type ResolvedStyle,
  type StyleSpec,
} from "@/components/liquid-charts/liquid/core/style";
import { niceDomain, ticks as niceTicks, type Domain } from "@/components/liquid-charts/liquid/core/scale";
import { labelPriorities, type LabelMode } from "@/components/liquid-charts/liquid/core/labels";
import type { Insets, Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { clamp, finite } from "@/components/liquid-charts/liquid/core/geometry";
import type { FigureKind } from "@/components/liquid-charts/liquid/core/figure";
import { numberFormat } from "@/components/liquid-charts/liquid/core/format";
import type { Rgb } from "@/components/liquid-charts/liquid/core/colour";
import { scaleUtc } from "@visx/scale";

export type AreaRow = Record<string, unknown>;
/** Several series always stack; `percent` stacks their shares of each point's total. */
export type AreaStack = "stacked" | "percent";
export type AreaDensity = Density;
export type AreaFormat = {
  kind: FigureKind;
  decimals?: number;
  signed?: boolean;
  unit?: string;
  currency?: string;
};
/** What the numbers are. Averages, prices and indices are rates by another name: a line. */
export type AreaMeasure = Measure | "average" | "price" | "index";
/** How the chart draws: poured liquid, flat filled areas (no WebGL, or forced), or a line. */
export type AreaMode = "liquid" | "flat" | "line";
export type Point = { x: number; y: number };

/** A number from a data cell; anything else (missing, null, text) is NaN, which draws nothing. */
export const cell = (value: unknown): number =>
  typeof value === "number" ? value : typeof value === "string" && value.trim() ? +value : NaN;

/** A time in ms from a cell: a Date, a number of ms, or a date string. NaN otherwise. */
export function timeValue(value: unknown): number {
  if (value instanceof Date) return value.getTime();
  if (typeof value === "number") return value;
  if (typeof value === "string" && value.trim()) return Date.parse(value);
  return NaN;
}

/** The `[series][point]` grid for `keys` over `rows`. */
export function seriesValues(rows: readonly AreaRow[], keys: readonly string[]): number[][] {
  return keys.map((key) => rows.map((row) => cell(row[key])));
}

/* ——— Model: interfaces in value units ——— */

export type AreaModel = {
  count: number;
  layers: number;
  /** `[layer][point]`, as given (NaN where missing). */
  raw: number[][];
  /** `[layer][point]`: where each layer starts and ends on the value axis (a share of the point's
   * total in a 100% stack). A missing value in a stack counts as zero; NaN where the whole point
   * is missing, which leaves a gap. */
  bottoms: number[][];
  tops: number[][];
  /** By point: the sum of the finite values, or NaN when none is. */
  totals: number[];
  /** By point: false where nothing is known, a gap in the liquid. */
  present: boolean[];
  domain: [number, number];
  /** True when any value is below zero. */
  negative: boolean;
};

export type AreaModelInput = {
  values: readonly (readonly number[])[];
  /** `none` keeps each series on its own (lines are never stacked). */
  stack?: AreaStack | "none";
  /** A fixed value domain; otherwise a nice one is found. */
  domain?: Domain;
  /** Values the domain must also cover: references, the top of a range band. */
  extra?: readonly number[];
  /** Keep zero in the domain (default true). A line of a rate does not need it. */
  zero?: boolean;
  /** The tick count the nice domain is rounded for, so its top lands on a tick (default 3). */
  tickCount?: number;
};

export function areaModel({
  values,
  stack = "stacked",
  domain,
  extra = [],
  zero = true,
  tickCount = 3,
}: AreaModelInput): AreaModel {
  const layers = values.length;
  const count = Math.max(0, ...values.map((row) => row.length));
  const percent = stack === "percent";
  const raw = values.map((row) => Array.from({ length: count }, (_, i) => cell(row[i])));
  const bottoms = raw.map(() => new Array<number>(count).fill(NaN));
  const tops = raw.map(() => new Array<number>(count).fill(NaN));
  const totals: number[] = [];
  const present: boolean[] = [];
  let negative = false;
  for (let i = 0; i < count; i++) {
    let sum = 0,
      whole = 0,
      any = false;
    for (let k = 0; k < layers; k++) {
      const v = raw[k][i];
      if (!finite(v)) continue;
      any = true;
      sum += v;
      whole += Math.abs(v);
      if (v < 0) negative = true;
    }
    totals.push(any ? sum : NaN);
    present.push(any);
    if (!any) continue;
    if (stack === "none") {
      for (let k = 0; k < layers; k++) {
        bottoms[k][i] = finite(raw[k][i]) ? 0 : NaN;
        tops[k][i] = raw[k][i];
      }
      continue;
    }
    let base = 0;
    for (let k = 0; k < layers; k++) {
      const v = finite(raw[k][i]) ? raw[k][i] : 0;
      const drawn = percent ? (whole ? v / whole : 0) : v;
      bottoms[k][i] = base;
      base += drawn;
      tops[k][i] = base;
    }
  }
  let resolved: [number, number];
  if (domain) resolved = [domain[0], domain[1]];
  else if (percent) resolved = [0, 1];
  else {
    const covered: number[] = [...extra];
    for (let k = 0; k < layers; k++)
      for (let i = 0; i < count; i++) if (finite(tops[k][i])) covered.push(tops[k][i]);
    resolved = niceDomain(covered, { includeZero: zero, count: tickCount });
  }
  return { count, layers, raw, bottoms, tops, totals, present, domain: resolved, negative };
}

/* ——— X positions ——— */

/**
 * Each point's x in px between `left` and `right`: evenly spread (categories), or by time when
 * `times` is given. The first point sits on the left edge and the last on the right; a single
 * point sits in the middle.
 */
export function xPositions(
  count: number,
  left: number,
  right: number,
  times?: readonly number[] | null,
): number[] {
  if (count <= 0) return [];
  if (count === 1) return [(left + right) / 2];
  if (times && times.length >= count) {
    const t0 = times[0],
      t1 = times[count - 1];
    if (finite(t0) && finite(t1) && t1 !== t0)
      return Array.from({ length: count }, (_, i) => {
        const t = finite(times[i]) ? times[i] : t0 + ((t1 - t0) * i) / (count - 1);
        return left + ((t - t0) / (t1 - t0)) * (right - left);
      });
  }
  return Array.from({ length: count }, (_, i) => left + ((right - left) * i) / (count - 1));
}

/** The index whose x is nearest `px` (xs ascending), or null when there are none. */
export function nearestIndex(xs: readonly number[], px: number): number | null {
  if (!xs.length) return null;
  let lo = 0,
    hi = xs.length - 1;
  while (hi - lo > 1) {
    const mid = (lo + hi) >> 1;
    if (xs[mid] <= px) lo = mid;
    else hi = mid;
  }
  return Math.abs(xs[hi] - px) < Math.abs(xs[lo] - px) ? hi : lo;
}

/* ——— The curve: monotone cubic through each run of known points ——— */

export type Curve = {
  xs: readonly number[];
  ys: readonly number[];
  /** dy/dx at each point (NaN where the point is missing). */
  slopes: number[];
  /** Runs of consecutive known points, [first, last] inclusive. */
  runs: [number, number][];
};

/**
 * A shape-preserving (monotone) cubic through the points: it never overshoots a peak or dips
 * below a trough, so the surface never shows a value the data does not have. Interior slopes are
 * the weighted harmonic mean of the neighbouring secants (zero at a turn); end slopes use the
 * three-point formula with the usual clamps. Missing points (non-finite y) split the curve into
 * runs; a run of one point has no curve.
 */
export function monotoneCurve(xs: readonly number[], ys: readonly number[]): Curve {
  const n = Math.min(xs.length, ys.length);
  const slopes = new Array<number>(n).fill(NaN);
  const runs: [number, number][] = [];
  let start = -1;
  for (let i = 0; i <= n; i++) {
    const ok = i < n && finite(ys[i]) && finite(xs[i]);
    if (ok && start < 0) start = i;
    if (!ok && start >= 0) {
      runs.push([start, i - 1]);
      start = -1;
    }
  }
  for (const [a, b] of runs) {
    if (a === b) {
      slopes[a] = 0;
      continue;
    }
    const h: number[] = [],
      d: number[] = [];
    for (let i = a; i < b; i++) {
      const w = Math.max(1e-9, xs[i + 1] - xs[i]);
      h.push(w);
      d.push((ys[i + 1] - ys[i]) / w);
    }
    const m = h.length;
    if (m === 1) {
      slopes[a] = slopes[b] = d[0];
      continue;
    }
    for (let j = 0; j <= m; j++) {
      let slope: number;
      if (j === 0 || j === m) {
        const [p, q] = j === 0 ? [0, 1] : [m - 1, m - 2];
        slope = ((2 * h[p] + h[q]) * d[p] - h[p] * d[q]) / (h[p] + h[q]);
        if (Math.sign(slope) !== Math.sign(d[p])) slope = 0;
        else if (Math.sign(d[p]) !== Math.sign(d[q]) && Math.abs(slope) > Math.abs(3 * d[p]))
          slope = 3 * d[p];
      } else if (d[j - 1] * d[j] <= 0) slope = 0;
      else {
        const w1 = 2 * h[j] + h[j - 1],
          w2 = h[j] + 2 * h[j - 1];
        slope = (w1 + w2) / (w1 / d[j - 1] + w2 / d[j]);
      }
      slopes[a + j] = slope;
    }
  }
  return { xs, ys, slopes, runs };
}

const hermite = (a: number, b: number, ma: number, mb: number, t: number) => {
  const t2 = t * t,
    t3 = t2 * t;
  return (
    (2 * t3 - 3 * t2 + 1) * a + (t3 - 2 * t2 + t) * ma + (-2 * t3 + 3 * t2) * b + (t3 - t2) * mb
  );
};

/** The curve's y at `x`, or NaN outside every run. */
export function curveAt(curve: Curve, x: number): number {
  const { xs, ys, slopes } = curve;
  for (const [a, b] of curve.runs) {
    if (x < xs[a] || x > xs[b]) continue;
    if (a === b) return ys[a];
    let i = a;
    while (i < b - 1 && xs[i + 1] <= x) i++;
    const h = Math.max(1e-9, xs[i + 1] - xs[i]);
    return hermite(ys[i], ys[i + 1], slopes[i] * h, slopes[i + 1] * h, (x - xs[i]) / h);
  }
  return NaN;
}

/** The SVG path of the curve: one cubic per segment, a subpath per run. Exact at rest. */
export function curvePath(curve: Curve): string {
  const { xs, ys, slopes } = curve;
  let d = "";
  for (const [a, b] of curve.runs) {
    if (a === b) continue;
    d += `M${r3(xs[a])} ${r3(ys[a])}`;
    for (let i = a; i < b; i++) {
      const h = (xs[i + 1] - xs[i]) / 3;
      d += `C${r3(xs[i] + h)} ${r3(ys[i] + slopes[i] * h)} ${r3(xs[i + 1] - h)} ${r3(ys[i + 1] - slopes[i + 1] * h)} ${r3(xs[i + 1])} ${r3(ys[i + 1])}`;
    }
  }
  return d;
}
const r3 = (value: number) => Math.round(value * 1000) / 1000;

/* ——— Sampling: what the shader, the edge, labels and tooltip read ——— */

/** Px between surface samples. Fine enough that the reconstruction is within a hundredth of a px
 * of the curve, coarse enough to animate cheaply. */
export const SAMPLE_STEP = 3;
/** At most this many samples per surface (a texture row). */
export const MAX_SAMPLES = 1024;

/** How many samples cover `width` px at `step`. */
export const sampleCount = (width: number, step = SAMPLE_STEP) =>
  clamp(Math.ceil(Math.max(0, width) / step) + 1, 2, MAX_SAMPLES);

/** The curve sampled at `count` evenly spaced x from `from` to `to`, NaN in gaps. */
export function sampleCurve(
  curve: Curve,
  from: number,
  to: number,
  count: number,
  out: Float32Array = new Float32Array(count),
): Float32Array {
  const { xs, ys, slopes, runs } = curve;
  const step = count > 1 ? (to - from) / (count - 1) : 0;
  let run = 0,
    i = runs.length ? runs[0][0] : 0;
  for (let j = 0; j < count; j++) {
    const x = from + step * j;
    while (run < runs.length && x > xs[runs[run][1]] + 1e-6) {
      run++;
      if (run < runs.length) i = runs[run][0];
    }
    if (run >= runs.length || x < xs[runs[run][0]] - 1e-6) {
      out[j] = NaN;
      continue;
    }
    const [a, b] = runs[run];
    if (a === b) {
      out[j] = NaN;
      continue;
    }
    while (i < b - 1 && xs[i + 1] <= x) i++;
    const h = Math.max(1e-9, xs[i + 1] - xs[i]);
    out[j] = hermite(
      ys[i],
      ys[i + 1],
      slopes[i] * h,
      slopes[i + 1] * h,
      clamp((x - xs[i]) / h, 0, 1),
    );
  }
  return out;
}

/** The value of evenly spaced samples at `x`, reconstructed exactly as the shader does
 * (Catmull–Rom tangents, one-sided at the ends of a run). NaN in gaps. */
export function sampledAt(samples: ArrayLike<number>, from: number, step: number, x: number) {
  const n = samples.length;
  if (n < 2 || !(step > 0)) return n === 1 ? samples[0] : NaN;
  const s = (x - from) / step;
  let i = Math.floor(s),
    t = s - i;
  if (i >= n - 1) {
    i = n - 2;
    t = 1;
  }
  if (i < 0) {
    i = 0;
    t = 0;
  }
  const a = samples[i],
    b = samples[i + 1];
  if (!finite(a) || !finite(b)) return NaN;
  const before = i > 0 && finite(samples[i - 1]) ? samples[i - 1] : 2 * a - b;
  const after = i + 2 < n && finite(samples[i + 2]) ? samples[i + 2] : 2 * b - a;
  return hermite(a, b, (b - before) / 2, (after - a) / 2, t);
}

/** An SVG path through evenly spaced samples that matches `sampledAt` exactly: one cubic per
 * step, a subpath per run, stopping at `limit` (the pour's leading edge). */
export function samplesPath(
  samples: ArrayLike<number>,
  from: number,
  step: number,
  limit = Infinity,
): string {
  const n = samples.length;
  let d = "";
  let open = false;
  const tangent = (j: number) => {
    const y = samples[j];
    const prev = j > 0 && finite(samples[j - 1]) ? samples[j - 1] : NaN;
    const next = j < n - 1 && finite(samples[j + 1]) ? samples[j + 1] : NaN;
    if (finite(prev) && finite(next)) return (next - prev) / 2;
    if (finite(next)) return next - y;
    if (finite(prev)) return y - prev;
    return 0;
  };
  for (let j = 0; j < n; j++) {
    const x = from + step * j;
    const y = samples[j];
    if (!finite(y) || x > limit + 1e-6) {
      open = false;
      if (x > limit) break;
      continue;
    }
    if (!open) {
      d += `M${r2(x)} ${r2(y)}`;
      open = true;
      continue;
    }
    const a = samples[j - 1];
    const ma = tangent(j - 1),
      mb = tangent(j);
    d += `C${r2(x - (step * 2) / 3)} ${r2(a + ma / 3)} ${r2(x - step / 3)} ${r2(y - mb / 3)} ${r2(x)} ${r2(y)}`;
  }
  return d;
}
const r2 = (value: number) => Math.round(value * 100) / 100;

/** Runs of finite samples (both edges finite, when a lower edge is given), [first, last]. */
export function sampleRuns(
  upper: ArrayLike<number>,
  lower?: ArrayLike<number> | null,
  count = upper.length,
): [number, number][] {
  const runs: [number, number][] = [];
  let start = -1;
  for (let j = 0; j <= count; j++) {
    const ok = j < count && finite(upper[j]) && (!lower || finite(lower[j]));
    if (ok && start < 0) start = j;
    if (!ok && start >= 0) {
      runs.push([start, j - 1]);
      start = -1;
    }
  }
  return runs;
}

/**
 * A filled band between an upper edge and a lower one (samples, or a constant floor), a subpath
 * per run: the upper edge as the same cubic the stroke uses, the lower as a fine polyline under
 * it. With `tip`, a run that reaches it closes down the pour's leading edge to the floor.
 */
export function bandPath(
  upper: ArrayLike<number>,
  lower: ArrayLike<number> | number,
  from: number,
  step: number,
  tip?: { x: number; floor: number } | null,
): string {
  const n = upper.length;
  const below = typeof lower === "number" ? null : lower;
  const lowAt = (j: number) => (below ? below[j] : (lower as number));
  let limit = n - 1;
  if (tip) limit = Math.min(n - 1, Math.floor((tip.x - from) / step + 1e-6));
  let d = "";
  for (const [a, b] of sampleRuns(upper, below, limit + 1)) {
    if (b <= a) continue;
    const slice = Array.prototype.slice.call(upper, a, b + 1) as number[];
    d += samplesPath(slice, from + a * step, step);
    const reachesTip = tip && b === limit && from + b * step < tip.x - 0.01;
    if (reachesTip) d += `L${r2(tip.x)} ${r2(tip.floor)}`;
    for (let j = b; j >= a; j--) d += `L${r2(from + j * step)} ${r2(lowAt(j))}`;
    d += "Z";
  }
  return d;
}

/* ——— The pour ——— */

/** The rounded leading edge's profile: a quarter ellipse, standing vertical where it meets the
 * floor and meeting the surface level, without a crease. `u` runs 0 at the tip to 1 one nose
 * length behind it. */
export const pourLift = (u: number) => {
  const t = clamp(u, 0, 1);
  return Math.sqrt(t * (2 - t));
};

/**
 * Where the poured surface is at `x`: the data line behind the leading edge, lowered towards the
 * floor inside it, and nothing (NaN) past the tip. Every interface of a stack takes the same
 * profile, so layers keep their order as they pour. A nose of 0 means the pour is over.
 */
export function pourY(y: number, x: number, tip: number, nose: number, floor: number): number {
  if (!finite(y)) return NaN;
  if (nose <= 0) return x > tip + 1e-6 ? NaN : y;
  if (x > tip) return NaN;
  return floor - (floor - y) * pourLift((tip - x) / nose);
}

/* ——— Colour ——— */

/** A blend through colour stops at t (0–1): one stop is flat, two a straight mix, more a smooth
 * Bézier blend (each stop pulls the colour towards it, as the approved liquid's ramp does). */
export function gradientAt(stops: readonly Rgb[], t: number): Rgb {
  const n = stops.length;
  if (!n) return [0.56, 0.56, 0.56];
  if (n === 1) return stops[0];
  const u = clamp(t, 0, 1),
    s = 1 - u;
  const out: [number, number, number] = [0, 0, 0];
  let binomial = 1;
  for (let i = 0; i < n; i++) {
    const weight = binomial * u ** i * s ** (n - 1 - i);
    for (let c = 0; c < 3; c++) out[c] += weight * stops[i][c];
    binomial = (binomial * (n - 1 - i)) / (i + 1);
  }
  return out;
}

export const rgbCss = ([r, g, b]: Rgb, alpha = 1) =>
  `rgb(${Math.round(r * 255)} ${Math.round(g * 255)} ${Math.round(b * 255)}${alpha < 1 ? ` / ${alpha}` : ""})`;

export const mix = (a: Rgb, b: Rgb, t: number): Rgb => [
  a[0] + (b[0] - a[0]) * t,
  a[1] + (b[1] - a[1]) * t,
  a[2] + (b[2] - a[2]) * t,
];

/* ——— Style: liquid, flat or a line ——— */

export type AreaStyleInput = {
  measure?: AreaMeasure;
  format?: AreaFormat;
  stack?: AreaStack;
  series: number;
  negative?: boolean;
  /** The value axis's low end; a liquid needs it at zero. */
  floor?: number;
  references?: boolean;
  density?: AreaDensity;
  material?: "liquid" | "flat";
};

/** The measure the data has: given, or inferred from the format (a percent that is not a share
 * of a whole is a rate). Averages, prices and indices are rates. */
export function areaMeasure(input: Pick<AreaStyleInput, "measure" | "format" | "stack">): Measure {
  const { measure, format, stack } = input;
  if (measure === "average" || measure === "price" || measure === "index") return "rate";
  if (measure) return measure;
  if (stack === "percent") return "share";
  if (format?.kind === "percent") return "rate";
  return "amount";
}

/**
 * Which style the data earns (docs/LIBRARY_COVERAGE.md, "Which style where", through the core's
 * `resolveStyle`): liquid for an amount, level or share from a zero baseline in up to three
 * layers; a line for a rate, an average or a non-zero baseline (filling to a baseline would say
 * "this much stuff", which is false for them); flat areas past three layers or when forced.
 */
export function areaStyle(input: AreaStyleInput): { mode: AreaMode; style: ResolvedStyle } {
  const measure = areaMeasure(input);
  const zeroBaseline = !input.negative && (input.floor ?? 0) === 0;
  const spec: StyleSpec = {
    geometry: "cartesian",
    marks: input.references ? ["area", "reference"] : ["area"],
    axis: "continuous",
    measure,
    zeroBaseline,
    series: input.series,
    stacked: input.series > 1,
    density: input.density,
    material: input.material ? { area: input.material } : undefined,
  };
  const style = resolveStyle(spec);
  const material = style.materials.area;
  const reason = style.reasons.area;
  const mode: AreaMode =
    material === "liquid"
      ? "liquid"
      : reason === "liquid-needs-an-amount" && input.material !== "flat"
        ? "line"
        : "flat";
  return { mode, style };
}

/* ——— Axes ——— */

/** Round value ticks inside the domain, low to high. */
export function valueTicks(domain: Domain, count = 3): number[] {
  return [...new Set(niceTicks(domain, count))].sort((a, b) => a - b);
}

/* Advance widths in em for Sofia Sans Semi Condensed, measured in the browser and rounded up, so
 * estimates err towards room. */
const EM: Record<string, number> = {
  ",": 0.25,
  ".": 0.25,
  " ": 0.21,
  $: 0.6,
  "%": 0.9,
  "−": 0.58,
  "-": 0.47,
  "+": 0.58,
  I: 0.25,
  J: 0.26,
  M: 0.74,
  W: 0.82,
  f: 0.36,
  i: 0.23,
  j: 0.23,
  l: 0.23,
  m: 0.8,
  r: 0.35,
  t: 0.38,
  w: 0.7,
};
const emOf = (char: string) =>
  EM[char] ?? (/[0-9]/.test(char) ? 0.56 : /[A-Z]/.test(char) ? 0.6 : 0.52);

/** An estimate of a line of chart text's width, px, at `size` px. */
export function textWidth(text: string, size: number): number {
  let em = 0;
  for (const char of text) em += emOf(char);
  return em * size;
}

/** An estimate of a `Figure`'s width: its currency sign and unit letters are set at 0.7 em. */
export function figureWidth(text: string, size: number): number {
  let px = 0;
  let unit = false;
  for (const char of text) {
    if (char === " ") unit = true;
    px += textWidth(char, unit || /[$%KMB]/.test(char) ? size * 0.7 : size);
  }
  return px;
}

/** Type sizes of the roles the axes use (micro for ticks, label for categories, figure S). */
export const TYPE = { micro: 11.5, label: 13, figure: 14 } as const;
/** A value label's line box (24px) grown by the focus lift (1.22), and its gap off the surface. */
const LIFTED_LABEL = Math.ceil(24 * 1.22);

/**
 * Insets that fit the axes: the widest tick on the left, a line of x labels below, room above
 * the surface for a lifted value label (or an event's tag), and a little on the right for the end
 * bead.
 */
export function areaInsets({
  ticks: tickLabels,
  labels,
  density = "standard",
  events = false,
}: {
  ticks: readonly string[];
  labels: LabelMode;
  density?: AreaDensity;
  events?: boolean;
}): Insets {
  const tile = density === "tile";
  const tickWidth = Math.ceil(
    tickLabels.reduce((w, t) => Math.max(w, textWidth(t, TYPE.micro)), 0),
  );
  const top = labels !== "none" ? LIFTED_LABEL + 6 : events ? 22 : tile ? 8 : 14;
  return {
    left: Math.max(tile ? 20 : 28, tickWidth + 14),
    right: tile ? 8 : 14,
    top: Math.max(top, events ? 22 : 0),
    bottom: tile ? 24 : 30,
  };
}

/**
 * Which x labels show when they would collide: every `step`-th, where a step fits the widest label
 * with some air. The focused one always shows, and shown labels too close to it step aside.
 */
export function xLabelVisibility(
  xs: readonly number[],
  widest: number,
  active: number | null = null,
  air = 14,
): boolean[] {
  const count = xs.length;
  if (!count) return [];
  const pitch = count > 1 ? Math.abs(xs[count - 1] - xs[0]) / (count - 1) : Infinity;
  const room = widest + air;
  const step = pitch > 0 ? Math.max(1, Math.ceil(room / pitch)) : 1;
  const visible = Array.from({ length: count }, (_, i) => i % step === 0);
  if (active !== null && active >= 0 && active < count) {
    for (let i = 0; i < count; i++)
      if (i !== active && visible[i] && Math.abs(xs[i] - xs[active]) < room) visible[i] = false;
    visible[active] = true;
  }
  return visible;
}

/** Round time ticks (UTC) between two times, about `count` of them. */
export function timeTicks(t0: number, t1: number, count = 5): number[] {
  if (!finite(t0) || !finite(t1) || t0 === t1) return finite(t0) ? [t0] : [];
  const scale = scaleUtc({ domain: [new Date(Math.min(t0, t1)), new Date(Math.max(t0, t1))] });
  return scale.ticks(Math.max(1, count)).map((date) => date.getTime());
}

const DAY = 86_400_000;
/** A short UTC label for a tick, sized to the span the axis covers: "Mar", "Mar 4", "14:00". */
export function timeTickFormat(span: number): (ms: number) => string {
  const options: Intl.DateTimeFormatOptions =
    span >= 2 * 365 * DAY
      ? { year: "numeric", timeZone: "UTC" }
      : span >= 120 * DAY
        ? { month: "short", timeZone: "UTC" }
        : span >= 2 * DAY
          ? { month: "short", day: "numeric", timeZone: "UTC" }
          : { hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" };
  const format = new Intl.DateTimeFormat("en-US", options);
  return (ms) => format.format(new Date(ms));
}

/** A long UTC title for a point in time, for the tooltip and screen readers. */
export function timeTitleFormat(span: number): (ms: number) => string {
  const options: Intl.DateTimeFormatOptions =
    span >= 120 * DAY
      ? { month: "long", year: "numeric", timeZone: "UTC" }
      : span >= 2 * DAY
        ? { weekday: "long", month: "long", day: "numeric", timeZone: "UTC" }
        : { weekday: "short", hour: "2-digit", minute: "2-digit", hour12: false, timeZone: "UTC" };
  const format = new Intl.DateTimeFormat("en-US", options);
  return (ms) => format.format(new Date(ms));
}

/* ——— Value labels ——— */

/**
 * A tick beside the first point's label reads as one phrase with it ("40 30"): the label sits by the
 * tick column, so a tick within 20 px of it gives way, as a bar's tick does for a reference. The
 * label sits above its point, its middle about 21 px up; the gap is measured in value units, from
 * the plot's height.
 */
export function firstLabelGiveWay(
  format: (value: number) => string,
  {
    values,
    mode,
    domain,
    plotHeight,
  }: {
    values: readonly number[];
    mode: LabelMode;
    domain: readonly [number, number];
    plotHeight: number;
  },
): (value: number) => string {
  const span = domain[1] - domain[0];
  const first = values[0];
  if (!(span > 0) || !(plotHeight > 0) || first === undefined || !(first >= 0)) return format;
  if (!(labelPriorities(values, mode, null)[0] > 0)) return format;
  const middle = first + (21 * span) / plotHeight;
  return (value) => (Math.abs(value - middle) * (plotHeight / span) < 20 ? "" : format(value));
}

/**
 * Label priorities for each point (core `labelPriorities`: auto shows the best, worst and latest;
 * all, ends or none), hiding points the pour has not reached yet. The focused point takes Infinity
 * unless the tooltip already shows its value.
 */
export function areaLabelPlan(
  values: readonly number[],
  {
    mode,
    active = null,
    tooltip = true,
    reached = Infinity,
    xs = [],
  }: {
    mode: LabelMode;
    active?: number | null;
    tooltip?: boolean;
    /** Px up to which the surface has settled (the pour's progress). */
    reached?: number;
    xs?: readonly number[];
  },
): number[] {
  const priorities = labelPriorities(values, mode, tooltip ? null : active);
  return priorities.map((priority, i) => {
    // A label waits until the settled surface has passed its point: at the pour's first frame
    // `reached` is the plot's left edge, and the first point's label must not show before the
    // liquid does.
    if (xs.length && xs[i] >= reached - 0.5) return 0;
    if (tooltip && active === i) return 0;
    return priority;
  });
}

/* ——— The tooltip ——— */

/** The highest point (smallest y) of the surface samples between two x, and at those x. */
export function surfaceCeiling(
  samples: ArrayLike<number>,
  from: number,
  step: number,
  left: number,
  right: number,
): number {
  let top = Infinity;
  const n = samples.length;
  if (!n || !(step > 0)) return top;
  for (const x of [left, right]) {
    const y = sampledAt(samples, from, step, clamp(x, from, from + step * (n - 1)));
    if (finite(y)) top = Math.min(top, y);
  }
  const a = Math.max(0, Math.floor((left - from) / step)),
    b = Math.min(n - 1, Math.ceil((right - from) / step));
  for (let j = a; j <= b; j++) if (finite(samples[j])) top = Math.min(top, samples[j]);
  return top;
}

/** The lowest point (largest y) of a sampled surface between two x positions: the trough a label
 * hung under a value below the baseline has to clear across its whole width. */
export function surfaceFloor(
  samples: ArrayLike<number>,
  from: number,
  step: number,
  left: number,
  right: number,
): number {
  let bottom = -Infinity;
  const n = samples.length;
  if (!n || !(step > 0)) return bottom;
  for (const x of [left, right]) {
    const y = sampledAt(samples, from, step, clamp(x, from, from + step * (n - 1)));
    if (finite(y)) bottom = Math.max(bottom, y);
  }
  const a = Math.max(0, Math.floor((left - from) / step)),
    b = Math.min(n - 1, Math.ceil((right - from) / step));
  for (let j = a; j <= b; j++) if (finite(samples[j])) bottom = Math.max(bottom, samples[j]);
  return bottom;
}

export type TooltipPlacement = {
  left: number;
  top: number;
  side: "above" | "right" | "left" | "below";
};

/**
 * Where the liquid tooltip goes: centred over the focused point and clear of the surface across
 * its whole width (so it never sits on the liquid or the bead), else beside the point (right,
 * then left, level with it), else below it. Always inside `bounds`, which stop above the x axis
 * and below the card header, so the card never covers either.
 */
export function liquidTooltipPosition(
  anchor: Point,
  size: { width: number; height: number },
  bounds: Rect,
  surface?: { samples: ArrayLike<number>; from: number; step: number } | null,
  gap = 16,
): TooltipPlacement {
  const { width: w, height: h } = size;
  const fitX = (x: number) => clamp(x, bounds.left, Math.max(bounds.left, bounds.right - w));
  const fitY = (y: number) => clamp(y, bounds.top, Math.max(bounds.top, bounds.bottom - h));
  const left = fitX(anchor.x - w / 2);
  const ceiling = surface
    ? Math.min(
        anchor.y,
        surfaceCeiling(surface.samples, surface.from, surface.step, left, left + w),
      )
    : anchor.y;
  const above = ceiling - gap - h;
  if (above >= bounds.top) return { left, top: above, side: "above" };
  const level = fitY(anchor.y - h / 2);
  const side = 18;
  if (anchor.x + side + w <= bounds.right)
    return { left: anchor.x + side, top: level, side: "right" };
  if (anchor.x - side - w >= bounds.left)
    return { left: anchor.x - side - w, top: level, side: "left" };
  return { left, top: fitY(anchor.y + gap), side: "below" };
}

/* ——— Projected stretches ——— */

/**
 * Where a projection's etch begins, px: at the last actual point before `from` (the first
 * projected point), so the stretch that leads to the first estimate reads as projected too. Null
 * when nothing is projected.
 */
export function projectionX(xs: readonly number[], from: number | null | undefined): number | null {
  if (from === null || from === undefined || !finite(from) || from >= xs.length) return null;
  const at = Math.max(0, Math.floor(from) - 1);
  return xs[at] ?? null;
}

/* ——— Formats ——— */

const intl = (format: AreaFormat, compact: boolean) => {
  const decimals = format.decimals ?? 0;
  const kind = format.kind;
  if (kind === "percent")
    return numberFormat({
      style: "percent",
      minimumFractionDigits: compact ? 0 : decimals,
      maximumFractionDigits: decimals,
    });
  const currency = kind === "currency" || kind === "currencyCompact";
  return numberFormat({
    ...(currency ? { style: "currency", currency: "USD" } : {}),
    ...(compact || kind === "compact" || kind === "currencyCompact"
      ? // WebKit pads compact fractions ("$6.0K") unless the minimum is pinned.
        {
          notation: "compact",
          minimumFractionDigits: 0,
          maximumFractionDigits: compact ? 1 : decimals,
        }
      : { minimumFractionDigits: decimals, maximumFractionDigits: decimals }),
  });
};

/** A value as plain text for screen readers and the data table ("-$6.2K", "1.24 TB"). */
export function formatValue(value: number, format: AreaFormat): string {
  if (!finite(value)) return "no data";
  const text = intl(format, false).format(Math.abs(value));
  const sign = value < 0 ? "-" : format.signed && value > 0 ? "+" : "";
  return sign + text + (format.unit ? ` ${format.unit}` : "");
}

/**
 * Tick labels for the value axis: compact where the numbers are large ("$40K", "12K"), whole
 * percents, a true minus, only the decimals the ticks need (0.5, 1.5), and the unit once, on the
 * highest tick. Pass the ticks; without them the domain's ends stand in.
 */
export function tickFormatter(
  format: AreaFormat,
  domain: Domain,
  ticks: readonly number[] = domain,
): (value: number) => string {
  const peak = Math.max(Math.abs(domain[0]), Math.abs(domain[1]));
  const kind = format.kind;
  const compact =
    kind === "compact" ||
    kind === "currencyCompact" ||
    (kind === "currency" && peak >= 1000) ||
    (kind === "number" && peak >= 10000);
  const share = kind === "percent";
  const places = (value: number) => {
    for (let d = 0; d < 3; d++)
      if (Math.abs(Math.round(value * 10 ** d) - value * 10 ** d) < 1e-6) return d;
    return 3;
  };
  const decimals = share || compact ? 0 : Math.max(0, ...ticks.map(places));
  const number = share
    ? numberFormat({ style: "percent", maximumFractionDigits: 0 })
    : compact
      ? intl({ kind, decimals: 0 }, true)
      : intl({ kind, decimals }, false);
  const highest = Math.max(...ticks);
  return (value) => {
    const text = number.format(Math.abs(value));
    const unit = format.unit && value === highest ? ` ${format.unit}` : "";
    return (value < 0 ? `−${text}` : text) + unit;
  };
}

/* ——— Defaults by density ——— */

export const DENSITY = {
  tile: { height: 168, ticks: 2 },
  standard: { height: 280, ticks: 3 },
  hero: { height: 360, ticks: 3 },
} as const satisfies Record<AreaDensity, { height: number; ticks: number }>;
