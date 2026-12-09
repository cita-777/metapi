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
 * The statistics every distribution chart rests on, as pure functions with no DOM: quantiles,
 * five-number summaries with Tukey whiskers, kernel density estimates (Gaussian, with reflection
 * at hard bounds such as zero), bandwidth rules, and histogram binning (Freedman–Diaconis with a
 * clamp, aligned to round steps and to a limit). Non-finite values are ignored everywhere.
 */

export type Bounds = { min?: number; max?: number };

/** The finite values, ascending. */
export function finiteSorted(values: readonly number[]): number[] {
  const out: number[] = [];
  for (const v of values) if (Number.isFinite(v)) out.push(v);
  return out.sort((a, b) => a - b);
}

/** The p-quantile (0–1) of ascending values, interpolated linearly between ranks (R type 7, as
 * numpy and d3 do). NaN for no values. */
export function quantileSorted(sorted: readonly number[], p: number): number {
  const n = sorted.length;
  if (!n || !Number.isFinite(p)) return NaN;
  if (n === 1) return sorted[0];
  const h = (n - 1) * Math.max(0, Math.min(1, p));
  const lo = Math.floor(h);
  const hi = Math.min(n - 1, lo + 1);
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (h - lo);
}

export const quantile = (values: readonly number[], p: number) =>
  quantileSorted(finiteSorted(values), p);

export function mean(values: readonly number[]): number {
  let sum = 0,
    n = 0;
  for (const v of values)
    if (Number.isFinite(v)) {
      sum += v;
      n++;
    }
  return n ? sum / n : NaN;
}

/** Sample standard deviation (n − 1). 0 for fewer than two values. */
export function deviation(values: readonly number[]): number {
  const m = mean(values);
  let sum = 0,
    n = 0;
  for (const v of values)
    if (Number.isFinite(v)) {
      sum += (v - m) ** 2;
      n++;
    }
  return n > 1 ? Math.sqrt(sum / (n - 1)) : 0;
}

/** Share of the ascending values at or below `x` (an empirical CDF), 0–1. */
export function shareAtOrBelow(sorted: readonly number[], x: number): number {
  const n = sorted.length;
  if (!n) return NaN;
  let lo = 0,
    hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (sorted[mid] <= x) lo = mid + 1;
    else hi = mid;
  }
  return lo / n;
}

export type Summary = {
  n: number;
  min: number;
  max: number;
  q1: number;
  median: number;
  q3: number;
  mean: number;
  /** Tukey's whiskers: the furthest values within `whisker` × IQR of the box. */
  low: number;
  high: number;
  /** Values beyond the whiskers, ascending. */
  outliers: number[];
};

/** Five numbers, the mean, whiskers and outliers. Null for no finite values. */
export function summarize(values: readonly number[], whisker = 1.5): Summary | null {
  const sorted = finiteSorted(values);
  return summarizeSorted(sorted, whisker);
}

export function summarizeSorted(sorted: readonly number[], whisker = 1.5): Summary | null {
  const n = sorted.length;
  if (!n) return null;
  const q1 = quantileSorted(sorted, 0.25),
    median = quantileSorted(sorted, 0.5),
    q3 = quantileSorted(sorted, 0.75);
  const reach = (q3 - q1) * whisker;
  const lowFence = q1 - reach,
    highFence = q3 + reach;
  let low = q1,
    high = q3;
  const outliers: number[] = [];
  let sum = 0;
  for (const v of sorted) {
    sum += v;
    if (v < lowFence || v > highFence) outliers.push(v);
    else {
      if (v < low) low = v;
      if (v > high) high = v;
    }
  }
  return {
    n,
    min: sorted[0],
    max: sorted[n - 1],
    q1,
    median,
    q3,
    mean: sum / n,
    low,
    high,
    outliers,
  };
}

/* ——— Kernel density ——— */

export type Bandwidth = number | "silverman" | "scott";

/** Silverman's rule of thumb: 0.9 · min(σ, IQR / 1.34) · n^−⅕. Falls back to σ, then to a tenth
 * of the magnitude (or 1), so all-equal values still get a positive bandwidth. */
export function silverman(values: readonly number[]): number {
  const sorted = finiteSorted(values);
  const n = sorted.length;
  if (!n) return 1;
  const sd = deviation(sorted);
  const iqr = quantileSorted(sorted, 0.75) - quantileSorted(sorted, 0.25);
  const spread = Math.min(sd, iqr / 1.34) || sd || iqr;
  if (spread > 0) return 0.9 * spread * n ** -0.2;
  return Math.abs(sorted[0]) / 10 || 1;
}

/** Scott's rule: 1.06 · σ · n^−⅕ (same fallbacks as Silverman's). */
export function scott(values: readonly number[]): number {
  const sorted = finiteSorted(values);
  const n = sorted.length;
  if (!n) return 1;
  const sd = deviation(sorted);
  if (sd > 0) return 1.06 * sd * n ** -0.2;
  return Math.abs(sorted[0]) / 10 || 1;
}

export function bandwidthOf(values: readonly number[], bandwidth: Bandwidth = "silverman") {
  if (typeof bandwidth === "number")
    return bandwidth > 0 && Number.isFinite(bandwidth) ? bandwidth : silverman(values);
  return bandwidth === "scott" ? scott(values) : silverman(values);
}

/** Evenly spaced points from `from` to `to`, inclusive (`count` ≥ 2). */
export function grid(from: number, to: number, count: number): number[] {
  const n = Math.max(2, Math.round(count));
  const step = (to - from) / (n - 1);
  return Array.from({ length: n }, (_, i) => (i === n - 1 ? to : from + step * i));
}

/** Where a density is worth drawing: the data's range, `cut` bandwidths beyond each end, but never
 * past a hard bound (response times and durations start at zero). */
export function densityExtent(
  values: readonly number[],
  bandwidth: number,
  { cut = 3, bounds = {} }: { cut?: number; bounds?: Bounds } = {},
): [number, number] {
  const sorted = finiteSorted(values);
  if (!sorted.length) return [0, 1];
  let lo = sorted[0] - cut * bandwidth,
    hi = sorted[sorted.length - 1] + cut * bandwidth;
  if (bounds.min !== undefined) lo = Math.max(lo, bounds.min);
  if (bounds.max !== undefined) hi = Math.min(hi, bounds.max);
  if (hi <= lo) hi = lo + (bandwidth || 1);
  return [lo, hi];
}

const SQRT_2PI = Math.sqrt(2 * Math.PI);

/**
 * A Gaussian kernel density estimate at each point of `at` (value units; a probability density,
 * so its integral over the line is 1). With `bounds`, the data is reflected at each bound so no
 * density leaks past it and the curve meets the bound at its true height; points outside the
 * bounds read 0. The kernel is cut at 4.5 bandwidths, and ascending values are searched, so a few
 * thousand values on a few hundred points stays cheap.
 */
export function kde(
  values: readonly number[],
  at: readonly number[],
  { bandwidth = "silverman", bounds = {} }: { bandwidth?: Bandwidth; bounds?: Bounds } = {},
): number[] {
  const sorted = finiteSorted(values);
  const n = sorted.length;
  if (!n) return at.map(() => 0);
  const h = bandwidthOf(sorted, bandwidth);
  const reach = 4.5 * h;
  const lowerIndex = (x: number) => {
    let lo = 0,
      hi = n;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (sorted[mid] < x) lo = mid + 1;
      else hi = mid;
    }
    return lo;
  };
  const sumNear = (x: number) => {
    let sum = 0;
    for (let i = lowerIndex(x - reach); i < n && sorted[i] <= x + reach; i++) {
      const u = (x - sorted[i]) / h;
      sum += Math.exp(-0.5 * u * u);
    }
    return sum;
  };
  const { min, max } = bounds;
  return at.map((x) => {
    if (!Number.isFinite(x)) return NaN;
    if ((min !== undefined && x < min) || (max !== undefined && x > max)) return 0;
    let sum = sumNear(x);
    // Reflection: a value v mirrored at the bound b sits at 2b − v, so the kernel mass that would
    // spill past b folds back inside.
    if (min !== undefined) sum += sumNear(2 * min - x);
    if (max !== undefined) sum += sumNear(2 * max - x);
    return sum / (n * h * SQRT_2PI);
  });
}

/* ——— Histogram bins ——— */

export type Bin = { from: number; to: number; count: number };

/** The smallest round step (1, 2, 2.5, 5 × a power of ten) at least `raw`. */
export function roundStep(raw: number): number {
  if (!Number.isFinite(raw) || raw <= 0) return 1;
  const power = 10 ** Math.floor(Math.log10(raw));
  for (const m of [1, 2, 2.5, 5, 10]) if (m * power >= raw * (1 - 1e-9)) return m * power;
  return 10 * power;
}

/** The Freedman–Diaconis bin count, clamped to [min, max] (a heavy tail or a tiny IQR would ask for
 * hundreds; very small samples for one or two). Falls back to Sturges when the IQR is zero. */
export function freedmanDiaconis(
  values: readonly number[],
  { min = 6, max = 48 }: { min?: number; max?: number } = {},
): number {
  const sorted = finiteSorted(values);
  const n = sorted.length;
  if (n < 2) return Math.max(1, Math.min(min, n));
  const span = sorted[n - 1] - sorted[0];
  if (span <= 0) return 1;
  const iqr = quantileSorted(sorted, 0.75) - quantileSorted(sorted, 0.25);
  const width = (2 * iqr) / Math.cbrt(n);
  const count = width > 0 ? Math.ceil(span / width) : Math.ceil(Math.log2(n) + 1);
  return Math.max(min, Math.min(max, count));
}

/**
 * Bin edges for raw values: about `bins` bins (Freedman–Diaconis when omitted) of a round width,
 * on a grid of that width aligned to `align` (a limit such as an SLA, so it lands on an edge) or
 * to zero, covering the data and `domain` when given. Explicit `thresholds` win (sorted, de-duplicated).
 */
export function binEdges(
  values: readonly number[],
  {
    bins,
    thresholds,
    align,
    domain,
  }: {
    bins?: number;
    thresholds?: readonly number[];
    align?: number;
    domain?: readonly [number, number];
  } = {},
): number[] {
  if (thresholds?.length) {
    const edges = [...new Set(thresholds.filter(Number.isFinite))].sort((a, b) => a - b);
    if (edges.length >= 2) return edges;
  }
  const sorted = finiteSorted(values);
  let lo = sorted.length ? sorted[0] : 0,
    hi = sorted.length ? sorted[sorted.length - 1] : 1;
  if (domain) {
    lo = Math.min(lo, domain[0]);
    hi = Math.max(hi, domain[1]);
  }
  if (hi <= lo) {
    const pad = Math.abs(lo) / 10 || 1;
    lo -= pad / 2;
    hi += pad / 2;
  }
  const count = bins && bins > 0 ? Math.round(bins) : freedmanDiaconis(sorted);
  const step = roundStep((hi - lo) / Math.max(1, count));
  const origin = align !== undefined && Number.isFinite(align) ? align : 0;
  const first = origin + Math.floor((lo - origin) / step + 1e-9) * step;
  const edges: number[] = [];
  for (let k = 0; ; k++) {
    // Rounding each edge to the step's own precision keeps 0.1 + 0.2 from leaking into labels.
    const edge = clean(first + k * step, step);
    edges.push(edge);
    if (edge >= hi - 1e-9 * step && edges.length >= 2) break;
    if (edges.length > 2000) break;
  }
  return edges;
}

const clean = (value: number, step: number) => {
  const places = Math.max(0, -Math.floor(Math.log10(step)) + 2);
  return Number(value.toFixed(Math.min(12, places)));
};

/** Counts per bin: each bin holds [from, to), the last one [from, to]. Values outside the edges
 * are not counted. */
export function binValues(values: readonly number[], edges: readonly number[]): Bin[] {
  const bins: Bin[] = [];
  for (let i = 0; i < edges.length - 1; i++)
    bins.push({ from: edges[i], to: edges[i + 1], count: 0 });
  if (!bins.length) return bins;
  const last = edges[edges.length - 1];
  for (const v of values) {
    if (!Number.isFinite(v) || v < edges[0] || v > last) continue;
    let lo = 0,
      hi = bins.length - 1;
    // The last bin whose start is at or below v.
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (edges[mid] <= v) lo = mid;
      else hi = mid - 1;
    }
    bins[lo].count++;
  }
  return bins;
}

/** The share of a binned distribution at or below `x`, interpolating inside the bin `x` falls in
 * (the reading for a pre-binned histogram). */
export function binnedShareBelow(bins: readonly Bin[], x: number): number {
  let total = 0,
    below = 0;
  for (const bin of bins) total += bin.count;
  if (!total) return NaN;
  for (const bin of bins) {
    if (x >= bin.to) below += bin.count;
    else if (x > bin.from) below += (bin.count * (x - bin.from)) / (bin.to - bin.from || 1);
  }
  return below / total;
}

/** The p-quantile of a binned distribution, interpolating linearly inside its bin. */
export function binnedQuantile(bins: readonly Bin[], p: number): number {
  let total = 0;
  for (const bin of bins) total += bin.count;
  if (!total || !bins.length) return NaN;
  const target = Math.max(0, Math.min(1, p)) * total;
  let seen = 0;
  for (const bin of bins) {
    if (bin.count > 0 && seen + bin.count >= target)
      return bin.from + ((target - seen) / bin.count) * (bin.to - bin.from);
    seen += bin.count;
  }
  return bins[bins.length - 1].to;
}
