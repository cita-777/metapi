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
 * The maths behind the area family's Wave 3 variants: the streamgraph and the threshold area. Pure
 * functions, no React and no DOM, unit-tested on their own.
 *
 * - A stream stacks its layers about a moving baseline instead of a floor: `wiggle` (Byron and
 *   Wattenberg, as d3's `stackOffsetWiggle`) keeps the layers' slopes small so each one reads as a
 *   ribbon, `silhouette` centres the total on zero. Layers are ordered inside out (the ones that
 *   peak earliest and latest on the outside, as d3's `stackOrderInsideOut`), and the stream is
 *   centred so it sits in the middle of the plot.
 * - A threshold area fills from a threshold value instead of zero: above it in one colour, below it
 *   in another, split exactly where the line crosses.
 * The liquid renderer pours a stream straight onto its moving baseline (per-sample floors) and a
 * threshold's two sides up from and down from the threshold, so no maths for that lives here.
 */

import { niceDomain } from "@/components/liquid-charts/liquid/core/scale";
import { finite } from "@/components/liquid-charts/liquid/core/geometry";

export type StreamOffset = "wiggle" | "silhouette";

/** The index of each series' peak (its first largest value), or Infinity for an empty series. */
function peaks(values: readonly (readonly number[])[]) {
  return values.map((row) => {
    let at = Infinity,
      best = -Infinity;
    row.forEach((v, i) => {
      if (finite(v) && v > best) {
        best = v;
        at = i;
      }
    });
    return at;
  });
}

/**
 * The inside-out order (d3's `stackOrderInsideOut`): series sorted by where they peak, then dealt
 * to the top and bottom of the stack so the totals stay balanced, the earliest peaks inside.
 * Returns series indices, bottom of the stack first.
 */
export function insideOutOrder(values: readonly (readonly number[])[]): number[] {
  const n = values.length;
  const at = peaks(values);
  const sums = values.map((row) => row.reduce((s, v) => s + (finite(v) && v > 0 ? v : 0), 0));
  const byPeak = Array.from({ length: n }, (_, i) => i).sort((a, b) => at[a] - at[b] || a - b);
  let top = 0,
    bottom = 0;
  const tops: number[] = [],
    bottoms: number[] = [];
  for (const j of byPeak) {
    if (top < bottom) {
      top += sums[j];
      tops.push(j);
    } else {
      bottom += sums[j];
      bottoms.push(j);
    }
  }
  return bottoms.reverse().concat(tops);
}

/**
 * The baseline under a stream of `layers` (`[layer][point]`, already in stacking order, bottom
 * first; values below zero or missing count as zero), one value per point, centred so that the
 * stream's middle averages zero across the points.
 * - `silhouette`: minus half the total, so the stream is symmetric about zero.
 * - `wiggle`: d3's `stackOffsetWiggle`, which minimises the weighted slope of every layer.
 */
export function streamBaseline(
  layers: readonly (readonly number[])[],
  offset: StreamOffset = "wiggle",
): number[] {
  const n = layers.length;
  const m = n ? Math.max(...layers.map((row) => row.length)) : 0;
  const v = (k: number, j: number) => {
    const value = layers[k][j];
    return finite(value) && value > 0 ? value : 0;
  };
  const totals = Array.from({ length: m }, (_, j) => {
    let sum = 0;
    for (let k = 0; k < n; k++) sum += v(k, j);
    return sum;
  });
  const baseline = new Array<number>(m).fill(0);
  if (offset === "silhouette") {
    for (let j = 0; j < m; j++) baseline[j] = -totals[j] / 2;
  } else {
    let y = 0;
    for (let j = 1; j < m; j++) {
      let s1 = 0,
        s2 = 0;
      for (let i = 0; i < n; i++) {
        const now = v(i, j),
          before = v(i, j - 1);
        let s3 = (now - before) / 2;
        for (let k = 0; k < i; k++) s3 += v(k, j) - v(k, j - 1);
        s1 += now;
        s2 += s3 * now;
      }
      baseline[j - 1] = y;
      if (s1) y -= s2 / s1;
    }
    if (m) baseline[m - 1] = y;
  }
  // Centre: the stream's middle averages zero.
  if (m) {
    let mean = 0;
    for (let j = 0; j < m; j++) mean += baseline[j] + totals[j] / 2;
    mean /= m;
    for (let j = 0; j < m; j++) baseline[j] -= mean;
  }
  return baseline;
}

export type StreamModel = {
  count: number;
  layers: number;
  /** Series indices in stacking order, bottom first. */
  order: number[];
  /** `[layer][point]` in stacking order: each layer's thickness (values below zero or missing
   * count as zero inside a known point; NaN where the whole point is missing). */
  thickness: number[][];
  /** By point: where the stream's bottom edge is (NaN where the point is missing). */
  baseline: number[];
  /** `[interface][point]`: the baseline and each layer's top, bottom first (layers + 1 rows). */
  interfaces: number[][];
  /** By point: the sum of the finite values, NaN when none is. */
  totals: number[];
  present: boolean[];
  /** A domain symmetric about zero that holds the whole stream with a little air. */
  domain: [number, number];
  /** True when a value below zero was drawn as zero. */
  clipped: boolean;
};

/** A stream of `values` (`[series][point]`, in the caller's order): ordered inside out, stacked on
 * its baseline, centred, with a symmetric domain. */
export function streamModel(
  values: readonly (readonly number[])[],
  { offset = "wiggle", order: fixed }: { offset?: StreamOffset; order?: readonly number[] } = {},
): StreamModel {
  const layers = values.length;
  const count = layers ? Math.max(...values.map((row) => row.length)) : 0;
  const order = fixed && fixed.length === layers ? [...fixed] : insideOutOrder(values);
  let clipped = false;
  const present = Array.from({ length: count }, (_, j) => values.some((row) => finite(row[j])));
  const thickness = order.map((k) =>
    Array.from({ length: count }, (_, j) => {
      if (!present[j]) return NaN;
      const v = values[k][j];
      if (finite(v) && v < 0) clipped = true;
      return finite(v) && v > 0 ? v : 0;
    }),
  );
  const totals = Array.from({ length: count }, (_, j) => {
    let sum = 0,
      any = false;
    for (const row of values)
      if (finite(row[j])) {
        sum += row[j];
        any = true;
      }
    return any ? sum : NaN;
  });
  const raw = streamBaseline(
    thickness.map((row) => row.map((v) => (finite(v) ? v : 0))),
    offset,
  );
  const baseline = raw.map((b, j) => (present[j] ? b : NaN));
  const interfaces: number[][] = [baseline];
  for (let k = 0; k < layers; k++)
    interfaces.push(interfaces[k].map((y, j) => (finite(y) ? y + thickness[k][j] : NaN)));
  let reach = 0;
  for (const row of interfaces)
    for (const y of row) if (finite(y)) reach = Math.max(reach, Math.abs(y));
  const half = reach ? reach * 1.06 : 1;
  return {
    count,
    layers,
    order,
    thickness,
    baseline,
    interfaces,
    totals,
    present,
    domain: [-half, half],
    clipped,
  };
}

/** A domain for a threshold area: nice, holding every value and the threshold itself. */
export function thresholdDomain(
  values: readonly number[],
  threshold: number,
  { count = 3, extra = [] }: { count?: number; extra?: readonly number[] } = {},
): [number, number] {
  return niceDomain([...values.filter(finite), threshold, ...extra], {
    includeZero: false,
    count,
  });
}

/**
 * Where a line crosses a level, exactly: for each pair of neighbouring known points on opposite
 * sides (one touching it counts once), the x where the line through them meets the level, found
 * on `at` (the chart's curve) by bisection when given, else by straight interpolation.
 */
export function crossings(
  xs: readonly number[],
  ys: readonly number[],
  level: number,
  at?: (x: number) => number,
): number[] {
  const out: number[] = [];
  for (let i = 0; i + 1 < Math.min(xs.length, ys.length); i++) {
    const a = ys[i] - level,
      b = ys[i + 1] - level;
    if (!finite(a) || !finite(b)) continue;
    if (a === 0) {
      if (i === 0 || !(out.length && out[out.length - 1] === xs[i])) out.push(xs[i]);
      continue;
    }
    if (a * b >= 0) continue;
    let lo = xs[i],
      hi = xs[i + 1];
    if (!at) {
      out.push(lo + ((hi - lo) * a) / (a - b));
      continue;
    }
    const sign = Math.sign(a);
    for (let k = 0; k < 40; k++) {
      const mid = (lo + hi) / 2;
      if (Math.sign(at(mid) - level) === sign) lo = mid;
      else hi = mid;
    }
    out.push((lo + hi) / 2);
  }
  return out;
}

/**
 * Two polyline paths through evenly spaced samples, one for the stretches above a level (smaller
 * y, in px) and one for those below, each cut exactly where the samples cross the level (by
 * straight interpolation between the two samples either side). Gaps (NaN) break both.
 */
export function splitPaths(
  samples: ArrayLike<number>,
  from: number,
  step: number,
  level: number,
): { above: string; below: string } {
  let above = "",
    below = "";
  let side: "above" | "below" | null = null;
  const r2 = (value: number) => Math.round(value * 100) / 100;
  const add = (which: "above" | "below", x: number, y: number, move: boolean) => {
    const seg = `${move ? "M" : "L"}${r2(x)} ${r2(y)}`;
    if (which === "above") above += seg;
    else below += seg;
  };
  for (let j = 0; j < samples.length; j++) {
    const x = from + step * j,
      y = samples[j];
    if (!finite(y)) {
      side = null;
      continue;
    }
    const now: "above" | "below" = y <= level ? "above" : "below";
    if (side === null) add(now, x, y, true);
    else if (now === side) add(now, x, y, false);
    else {
      const px = from + step * (j - 1),
        py = samples[j - 1];
      const t = (level - py) / (y - py);
      const cx = px + (x - px) * t;
      add(side, cx, level, false);
      add(now, cx, level, true);
      add(now, x, y, false);
    }
    side = now;
  }
  return { above, below };
}

/**
 * Where a series' name fits inside its stream: the sample where the layer is thickest among
 * those with room for the label's width either side, if it is at least `height` thick there.
 * `lower` and `upper` are the layer's bottom and top edges in px (upper above, smaller y). Returns
 * the label's centre, or null when it fits nowhere.
 */
export function streamLabelSpot(
  lower: ArrayLike<number>,
  upper: ArrayLike<number>,
  from: number,
  step: number,
  { width, height, left, right }: { width: number; height: number; left: number; right: number },
): { x: number; y: number; thickness: number } | null {
  let best: { x: number; y: number; thickness: number } | null = null;
  const half = width / 2 + 6;
  for (let j = 0; j < Math.min(lower.length, upper.length); j++) {
    const x = from + step * j;
    if (x - half < left || x + half > right) continue;
    // The thinnest the layer gets under the label's width, so the label never pokes out.
    const span = Math.ceil(half / step);
    let thin = Infinity,
      mid = 0;
    for (let k = Math.max(0, j - span); k <= Math.min(lower.length - 1, j + span); k++) {
      const t = lower[k] - upper[k];
      if (!finite(t)) {
        thin = -Infinity;
        break;
      }
      thin = Math.min(thin, t);
    }
    if (!(thin >= height)) continue;
    mid = (lower[j] + upper[j]) / 2;
    if (!best || thin > best.thickness) best = { x, y: mid, thickness: thin };
  }
  return best;
}
