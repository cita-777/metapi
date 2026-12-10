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
 * Layout for the distribution family, as pure functions of data and size (unit-tested on their
 * own): histogram bins and their glass pieces (split where a reference or a limit cuts a bin),
 * edge labels that read cleanly, box plot geometry, and the shared value grids, scales and rows
 * that violins, densities and ridgelines pour onto.
 */

import {
  bandwidthOf,
  binEdges,
  binnedQuantile as binnedQuantileLocal,
  binValues,
  densityExtent,
  finiteSorted,
  grid,
  kde,
  quantileSorted as quantileSortedLocal,
  roundStep,
  summarizeSorted,
  type Bandwidth,
  type Bin,
  type Bounds,
  type Summary,
} from "./stats";
import {
  band,
  linear,
  niceDomain,
  ticks as niceTicks,
  type Band,
  type Linear,
} from "@/components/liquid-charts/liquid/core/scale";
import { clamp, plotRect, settle, type Insets, type Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { numberFormat, textWidth, TYPE, type ValueFormat } from "@/components/liquid-charts/liquid/core/format";
import type { LabelMode } from "@/components/liquid-charts/liquid/core/style";

export type DistributionDensity = "tile" | "standard" | "hero";
export type DistributionFormat = ValueFormat;
export type DistributionLayout = "vertical" | "horizontal";

export const DENSITY = {
  tile: { height: 168, ticks: 2, column: 28, violin: 64 },
  standard: { height: 280, ticks: 4, column: 40, violin: 112 },
  hero: { height: 360, ticks: 5, column: 52, violin: 140 },
} as const satisfies Record<
  DistributionDensity,
  { height: number; ticks: number; column: number; violin: number }
>;

/* ——— Histogram ——— */

export type HistogramModel = {
  bins: Bin[];
  /** The comparison distribution on the same edges, or null. */
  compare: Bin[] | null;
  edges: number[];
  total: number;
  compareTotal: number;
  /** The raw values, ascending, when the histogram was binned here (exact quantiles), else null. */
  sorted: number[] | null;
  compareSorted: number[] | null;
  /** The value axis: first edge to last. */
  domain: [number, number];
};

const isBins = (input: readonly number[] | readonly Bin[]): input is readonly Bin[] =>
  input.length > 0 && typeof input[0] === "object";

/** Spreads pre-binned counts onto other edges by overlap (a comparison binned differently). */
export function rebin(bins: readonly Bin[], edges: readonly number[]): Bin[] {
  const out = binValues([], edges);
  for (const bin of bins) {
    const width = bin.to - bin.from;
    for (const target of out) {
      const overlap = Math.min(bin.to, target.to) - Math.max(bin.from, target.from);
      if (overlap > 0) target.count += width > 0 ? (bin.count * overlap) / width : bin.count;
    }
  }
  return out;
}

/**
 * Bins for raw values (about `bins` bins, or Freedman–Diaconis, on round edges aligned to `align`)
 * or pre-binned data as given, and a comparison on the same edges.
 */
export function histogramModel({
  data,
  compare,
  bins,
  thresholds,
  align,
  domain,
}: {
  data: readonly number[] | readonly Bin[];
  compare?: readonly number[] | readonly Bin[] | null;
  bins?: number;
  thresholds?: readonly number[];
  align?: number;
  domain?: readonly [number, number];
}): HistogramModel {
  let edges: number[];
  let main: Bin[];
  let sorted: number[] | null = null;
  if (isBins(data)) {
    main = [...data]
      .filter((b) => Number.isFinite(b.from) && Number.isFinite(b.to) && b.to > b.from)
      .map((b) => ({ from: b.from, to: b.to, count: Number.isFinite(b.count) ? b.count : 0 }))
      .sort((a, b) => a.from - b.from);
    edges = main.length ? [main[0].from, ...main.map((b) => b.to)] : [];
  } else {
    sorted = finiteSorted(data);
    const pool =
      compare && compare.length && !isBins(compare)
        ? [...sorted, ...finiteSorted(compare)]
        : sorted;
    edges = pool.length ? binEdges(pool, { bins, thresholds, align, domain }) : [];
    main = binValues(sorted, edges);
  }
  let compareBins: Bin[] | null = null;
  let compareSorted: number[] | null = null;
  if (compare && compare.length && edges.length >= 2) {
    if (isBins(compare)) {
      const same =
        compare.length === main.length && compare.every((b, i) => b.from === main[i].from);
      compareBins = same ? compare.map((b) => ({ ...b })) : rebin(compare, edges);
    } else {
      compareSorted = finiteSorted(compare);
      compareBins = binValues(compareSorted, edges);
    }
  }
  const sum = (list: readonly Bin[] | null) => (list ?? []).reduce((a, b) => a + b.count, 0);
  return {
    bins: main,
    compare: compareBins,
    edges,
    total: sum(main),
    compareTotal: sum(compareBins),
    sorted,
    compareSorted,
    domain: edges.length >= 2 ? [edges[0], edges[edges.length - 1]] : [0, 1],
  };
}

export type HistogramMeasure = "count" | "share";
export type HistogramCompare = "ghost" | "pair";

/** One glass piece: a bin, or part of a bin where a reference or limit cuts it. */
export type HistogramBar = {
  key: string;
  bin: number;
  role: "live" | "compare";
  /** Value-axis extent of this piece. */
  from: number;
  to: number;
  /** Height in the measure's units (a count or a share). */
  value: number;
  /** Beyond the limit: etched (style rule 10). */
  pattern: boolean;
  cross: number;
  base: number;
  thickness: number;
  length: number;
};

/** A reference cutting the glass: the gap at `x` glows (style rule 9). */
export type HistogramGap = {
  /** The reference's index in the request. */
  reference: number;
  value: number;
  /** Where the gap is drawn (an existing bin edge when the reference is within a few px of one). */
  x: number;
  /** The bins on either side (the same bin when the reference splits it). */
  left: number | null;
  right: number | null;
  snapped: boolean;
};

export type HistogramGeometry = {
  plot: Rect;
  /** Value → frame x, and count or share → frame y. */
  x: Linear;
  y: Linear;
  heightDomain: [number, number];
  bars: HistogramBar[];
  gaps: HistogramGap[];
  /** Where the limit's seam is drawn, or null. */
  limitX: number | null;
  /** The bin under a frame x, or null. */
  binAt: (px: number) => number | null;
  /** The thinnest piece, px (for the 5 px glass rule). */
  thinnest: number;
};

/** Each bin's height in the measure (count, or share of its own distribution's total). */
export function binHeights(bins: readonly Bin[], total: number, measure: HistogramMeasure) {
  return bins.map((b) => (measure === "share" ? (total ? b.count / total : 0) : b.count));
}

/**
 * Glass pieces for a histogram at a size. Bins touch with a hairline `gap`. A reference inside a
 * bin splits it into two pieces with a glowing gap at its exact value, unless it lies within a
 * few px of an edge, where the existing gap glows instead. A limit splits the bin it falls in,
 * and every piece beyond it is etched. With a comparison, each bin holds two bars side by side
 * (the comparison first), and references sit in the nearest edge gap.
 */
export function histogramGeometry(
  model: HistogramModel,
  {
    width,
    height,
    insets,
    measure = "count",
    compare = null,
    limit,
    references = [],
    gap = 2,
    heightDomain,
  }: {
    width: number;
    height: number;
    insets: Insets;
    measure?: HistogramMeasure;
    compare?: HistogramCompare | null;
    limit?: number | null;
    references?: readonly number[];
    gap?: number;
    heightDomain?: readonly [number, number];
  },
): HistogramGeometry {
  const plot = plotRect({ width, height }, insets);
  const x = linear(model.domain, [plot.left, plot.right]);
  const live = binHeights(model.bins, model.total, measure);
  const ghost = model.compare ? binHeights(model.compare, model.compareTotal, measure) : null;
  const domain = heightDomain ?? histogramHeightDomain(model, measure);
  const y = linear(domain, [plot.bottom, plot.top]);
  const paired = !!(ghost && compare);
  const snapPx = Math.max(4, gap * 2);
  const bars: HistogramBar[] = [];
  const gaps: HistogramGap[] = [];
  const hasLimit = limit !== null && limit !== undefined && Number.isFinite(limit);

  // Cuts, by bin: references (lit) and the limit (a seam).
  const cuts = new Map<number, { value: number; px: number }[]>();
  const addCut = (bin: number, value: number) => {
    const list = cuts.get(bin) ?? [];
    if (!list.some((c) => Math.abs(c.px - x(value)) < 1)) list.push({ value, px: x(value) });
    cuts.set(bin, list);
  };
  const binOf = (value: number) =>
    model.bins.findIndex(
      (b, i) => value >= b.from && (value < b.to || (i === model.bins.length - 1 && value <= b.to)),
    );
  references.forEach((value, reference) => {
    if (!Number.isFinite(value)) return;
    const i = binOf(value);
    if (i < 0) return;
    const b = model.bins[i];
    const px = x(value);
    const nearFrom = px - x(b.from) < snapPx,
      nearTo = x(b.to) - px < snapPx;
    if (paired || nearFrom || nearTo) {
      // Sit in the edge gap nearest the value.
      const toEdge = paired
        ? Math.abs(px - x(b.to)) < Math.abs(px - x(b.from))
        : nearTo && !nearFrom;
      const edge = toEdge ? b.to : b.from;
      gaps.push({
        reference,
        value,
        x: x(edge),
        left: toEdge ? i : i > 0 ? i - 1 : null,
        right: toEdge ? (i < model.bins.length - 1 ? i + 1 : null) : i,
        snapped: true,
      });
    } else {
      gaps.push({ reference, value, x: px, left: i, right: i, snapped: false });
      addCut(i, value);
    }
  });
  let limitX: number | null = null;
  if (hasLimit) {
    const i = binOf(limit);
    if (i >= 0) {
      const b = model.bins[i];
      const px = x(limit);
      if (px - x(b.from) >= snapPx && x(b.to) - px >= snapPx && !paired) {
        addCut(i, limit);
        limitX = px;
      }
    }
  }

  let thinnest = Infinity;
  model.bins.forEach((b, i) => {
    const left = x(b.from) + gap / 2,
      right = x(b.to) - gap / 2;
    const slot = Math.max(0, right - left);
    if (paired && ghost) {
      const inner = Math.min(2, slot / 6);
      const thickness = Math.max(0, (slot - inner) / 2);
      const beyond = hasLimit && (b.from + b.to) / 2 > limit;
      for (const [role, value, cross] of [
        ["compare", ghost[i], left + thickness / 2],
        ["live", live[i], right - thickness / 2],
      ] as const) {
        bars.push({
          key: `${role}-${i}`,
          bin: i,
          role,
          from: b.from,
          to: b.to,
          value,
          pattern: role === "live" && beyond,
          cross: settle(cross),
          base: settle(plot.bottom),
          thickness: settle(thickness),
          length: settle(Math.max(0, plot.bottom - y(value))),
        });
        thinnest = Math.min(thinnest, thickness);
      }
      return;
    }
    // Split at the cuts, dropping slivers.
    const points = (cuts.get(i) ?? [])
      .filter((c) => c.px > left + 1 && c.px < right - 1)
      .sort((a, c) => a.px - c.px);
    const stops = [
      { value: b.from, px: left, end: left },
      ...points.map((c) => ({ value: c.value, px: c.px - gap / 2, end: c.px + gap / 2 })),
      { value: b.to, px: right, end: right },
    ];
    for (let k = 0; k < stops.length - 1; k++) {
      const start = stops[k].end,
        end = stops[k + 1].px;
      const from = stops[k].value,
        to = stops[k + 1].value;
      if (end - start < 1) continue;
      const beyond = hasLimit && from >= limit - 1e-9 * Math.abs(limit || 1);
      bars.push({
        key: `live-${i}-${k}`,
        bin: i,
        role: "live",
        from,
        to,
        value: live[i],
        pattern: beyond,
        cross: settle((start + end) / 2),
        base: settle(plot.bottom),
        thickness: settle(end - start),
        length: settle(Math.max(0, plot.bottom - y(live[i]))),
      });
      thinnest = Math.min(thinnest, end - start);
    }
  });

  const binAt = (px: number) => {
    if (!model.bins.length || px < plot.left - 6 || px > plot.right + 6) return null;
    const v = x.invert(clamp(px, plot.left, plot.right));
    const i = binOf(clamp(v, model.domain[0], model.domain[1]));
    return i < 0 ? model.bins.length - 1 : i;
  };
  // The 5 px rule looks at whole bins: a sliver where a reference cuts a bin is still glass.
  const slot = paired
    ? thinnest
    : Math.min(...model.bins.map((b) => x(b.to) - x(b.from) - gap), Infinity);
  return {
    plot,
    x,
    y,
    heightDomain: [domain[0], domain[1]],
    bars,
    gaps,
    limitX,
    binAt,
    thinnest: Number.isFinite(slot) ? slot : 0,
  };
}

/** The height axis: zero to a nice ceiling over the live and comparison bins. */
export function histogramHeightDomain(
  model: HistogramModel,
  measure: HistogramMeasure,
  count = 4,
): [number, number] {
  const values = [
    ...binHeights(model.bins, model.total, measure),
    ...(model.compare ? binHeights(model.compare, model.compareTotal, measure) : []),
  ];
  return niceDomain(values, { includeZero: true, count });
}

/**
 * Which bin edges carry a label: on an even grid of edges, the smallest round multiple of the bin
 * width whose labels clear each other by `air` px (so labels read 0, 200, 400 rather than 0, 150,
 * 300); on uneven edges, greedily from the left. Every edge still gets a tick.
 */
export function edgeLabels(
  edges: readonly number[],
  position: (value: number) => number,
  labelWidth: (value: number) => number,
  air = 12,
): boolean[] {
  const n = edges.length;
  if (!n) return [];
  const widest = Math.max(...edges.map(labelWidth));
  const need = widest + air;
  const step = n > 1 ? edges[1] - edges[0] : 0;
  const even =
    n > 2 &&
    step > 0 &&
    edges.every((e, i) => i === 0 || Math.abs(e - edges[i - 1] - step) < step * 1e-6);
  if (even) {
    const ppu = Math.abs(position(edges[0] + step) - position(edges[0])) / step;
    for (let m = 1; m <= n; m++) {
      const labelStep = m * step;
      if (labelStep * ppu < need) continue;
      const round = Math.abs(roundStep(labelStep) - labelStep) < labelStep * 1e-6;
      if (!round && m < n) continue;
      const on = edges.map((e) => {
        const k = e / labelStep;
        return Math.abs(k - Math.round(k)) < 1e-6;
      });
      if (on.filter(Boolean).length >= Math.min(2, n)) return on;
      // A grid that never lands on a multiple (an offset origin): every m-th edge from the first.
      return edges.map((_, i) => i % m === 0);
    }
    return edges.map((_, i) => i === 0);
  }
  const shown = new Array<boolean>(n).fill(false);
  let last = -Infinity;
  edges.forEach((e, i) => {
    const px = position(e);
    if (px - last >= need) {
      shown[i] = true;
      last = px;
    }
  });
  return shown;
}

/* ——— Box plots ——— */

/** A precomputed box: quartiles and whiskers are required, the rest optional. */
export type BoxStats = {
  q1: number;
  median: number;
  q3: number;
  low: number;
  high: number;
  mean?: number;
  n?: number;
  min?: number;
  max?: number;
  outliers?: readonly number[];
};

/** A box from raw values (Tukey whiskers at `whisker` × IQR) or from precomputed stats. */
export function boxStats(
  input: readonly number[] | BoxStats | null | undefined,
  whisker = 1.5,
): BoxStats | null {
  if (!input) return null;
  if (Array.isArray(input)) {
    const s: Summary | null = summarizeSorted(finiteSorted(input as readonly number[]), whisker);
    return s;
  }
  const b = input as BoxStats;
  if (![b.q1, b.median, b.q3].every(Number.isFinite)) return null;
  const [q1, median, q3] = [b.q1, b.median, b.q3].sort((a, c) => a - c);
  return {
    ...b,
    q1,
    median,
    q3,
    low: Number.isFinite(b.low) ? Math.min(b.low, q1) : q1,
    high: Number.isFinite(b.high) ? Math.max(b.high, q3) : q3,
    outliers: (b.outliers ?? []).filter(Number.isFinite),
  };
}

export type BoxModel = {
  /** Every box, category by category, series within. Missing boxes are left out. */
  boxes: { category: number; series: number; stats: BoxStats }[];
  categories: number;
  series: number;
  domain: [number, number];
};

/** Boxes for `[category][series]` inputs on one nice value domain (zero only when asked). */
export function boxModel(
  inputs: readonly (readonly (readonly number[] | BoxStats | null | undefined)[])[],
  {
    whisker = 1.5,
    domain,
    includeZero = false,
    tickCount = 4,
  }: {
    whisker?: number;
    domain?: readonly [number, number];
    includeZero?: boolean;
    tickCount?: number;
  } = {},
): BoxModel {
  const boxes: BoxModel["boxes"] = [];
  let series = 0;
  inputs.forEach((row, category) => {
    series = Math.max(series, row.length);
    row.forEach((input, s) => {
      const stats = boxStats(input, whisker);
      if (stats) boxes.push({ category, series: s, stats });
    });
  });
  const extent = boxes.flatMap((b) => [b.stats.low, b.stats.high, ...(b.stats.outliers ?? [])]);
  return {
    boxes,
    categories: inputs.length,
    series: Math.max(1, series),
    domain: domain
      ? [domain[0], domain[1]]
      : niceDomain(extent, { includeZero, count: Math.round(tickCount * 1.5) }),
  };
}

export type BoxShape = {
  key: string;
  category: number;
  series: number;
  stats: BoxStats;
  /** Centre across the value axis, and positions along it (frame px). */
  cross: number;
  thickness: number;
  q1: number;
  median: number;
  q3: number;
  low: number;
  high: number;
  outliers: number[];
};

export type BoxGeometry = {
  plot: Rect;
  value: Linear;
  slots: Band;
  thickness: number;
  boxes: BoxShape[];
};

/** Where every box, whisker and outlier sits for a size and layout. */
export function boxGeometry(
  model: BoxModel,
  {
    width,
    height,
    insets,
    layout = "vertical",
    maxThickness = 40,
    gap = 6,
  }: {
    width: number;
    height: number;
    insets: Insets;
    layout?: DistributionLayout;
    maxThickness?: number;
    gap?: number;
  },
): BoxGeometry {
  const plot = plotRect({ width, height }, insets);
  const vertical = layout === "vertical";
  const value = vertical
    ? linear(model.domain, [plot.bottom, plot.top])
    : linear(model.domain, [plot.left, plot.right]);
  const across: [number, number] = vertical ? [plot.left, plot.right] : [plot.top, plot.bottom];
  const slots = band(model.categories, across, { paddingInner: 0.34, paddingOuter: 0.2 });
  const n = model.series;
  const space = n > 1 ? Math.min(gap, slots.bandwidth / (3 * (n - 1))) : 0;
  const thickness = Math.max(2, Math.min(maxThickness, (slots.bandwidth - space * (n - 1)) / n));
  const span = thickness * n + space * (n - 1);
  const boxes = model.boxes.map(({ category, series, stats }) => {
    const cross = slots.centre(category) - span / 2 + thickness / 2 + series * (thickness + space);
    return {
      key: `${category}-${series}`,
      category,
      series,
      stats,
      cross: settle(cross),
      thickness: settle(thickness),
      q1: settle(value(stats.q1)),
      median: settle(value(stats.median)),
      q3: settle(value(stats.q3)),
      low: settle(value(stats.low)),
      high: settle(value(stats.high)),
      outliers: (stats.outliers ?? []).map((v) => settle(value(v))),
    };
  });
  return { plot, value, slots, thickness, boxes };
}

/** Where an engraved median sits along a box, as a share of its length from Q1 (null when the
 * box has no length, so there is nothing to engrave). */
export function medianMark(stats: Pick<BoxStats, "q1" | "median" | "q3">): number | null {
  const span = stats.q3 - stats.q1;
  if (!(span > 0)) return null;
  return clamp((stats.median - stats.q1) / span, 0, 1);
}

/* ——— Densities: violins, overlays and ridgelines share one model ——— */

export type DensityModel = {
  /** The value axis (nice) and the grid of values every curve is sampled on. */
  domain: [number, number];
  grid: number[];
  /** `[group][point]` probability densities on the grid. */
  curves: number[][];
  /** Each curve's highest density, and the highest of all. */
  peaks: number[];
  peak: number;
  bandwidths: number[];
  sorted: number[][];
  summaries: (Summary | null)[];
};

/**
 * Kernel densities for several groups on one grid. Each group gets its own bandwidth (Silverman's
 * rule unless `bandwidth` says otherwise); the grid spans the nice value domain that covers every
 * curve's extent (data ± 3 bandwidths, never past `bounds`), so every group shares one axis.
 */
export function densityModel(
  groups: readonly (readonly number[])[],
  {
    bandwidth = "silverman",
    bounds = {},
    steps = 128,
    domain,
    cut = 3,
    tickCount = 4,
    whisker = 1.5,
  }: {
    bandwidth?: Bandwidth;
    bounds?: Bounds;
    steps?: number;
    domain?: readonly [number, number];
    cut?: number;
    tickCount?: number;
    whisker?: number;
  } = {},
): DensityModel {
  const sorted = groups.map((g) => finiteSorted(g));
  const bandwidths = sorted.map((s) => (s.length ? bandwidthOf(s, bandwidth) : 1));
  let lo = Infinity,
    hi = -Infinity;
  sorted.forEach((s, i) => {
    if (!s.length) return;
    const [a, b] = densityExtent(s, bandwidths[i], { cut, bounds });
    lo = Math.min(lo, a);
    hi = Math.max(hi, b);
  });
  let axis: [number, number];
  if (domain) axis = [domain[0], domain[1]];
  else if (lo > hi) axis = [0, 1];
  else {
    axis = niceDomain([lo, hi], { includeZero: false, count: tickCount });
    // A nice domain may round past a hard bound; the bound wins.
    if (bounds.min !== undefined) axis[0] = Math.max(axis[0], bounds.min);
    if (bounds.max !== undefined) axis[1] = Math.min(axis[1], bounds.max);
  }
  const points = grid(axis[0], axis[1], steps);
  const curves = sorted.map((s, i) =>
    s.length ? kde(s, points, { bandwidth: bandwidths[i], bounds }) : points.map(() => 0),
  );
  const peaks = curves.map((c) => c.reduce((m, v) => (Number.isFinite(v) && v > m ? v : m), 0));
  return {
    domain: axis,
    grid: points,
    curves,
    peaks,
    peak: Math.max(0, ...peaks),
    bandwidths,
    sorted,
    summaries: sorted.map((s) => summarizeSorted(s, whisker)),
  };
}

/** A curve's density at any value, linearly between grid points (0 outside the grid). */
export function densityAt(model: Pick<DensityModel, "grid">, curve: readonly number[], v: number) {
  const g = model.grid;
  const n = g.length;
  if (n < 2 || !Number.isFinite(v) || v < g[0] || v > g[n - 1]) return 0;
  const t = ((v - g[0]) / (g[n - 1] - g[0])) * (n - 1);
  const i = Math.min(n - 2, Math.floor(t));
  const f = t - i;
  return curve[i] * (1 - f) + curve[i + 1] * f;
}

/** The nearest grid index to a value. */
export const gridIndex = (model: Pick<DensityModel, "grid">, v: number) => {
  const g = model.grid;
  const n = g.length;
  if (n < 2) return 0;
  return clamp(Math.round(((v - g[0]) / (g[n - 1] - g[0])) * (n - 1)), 0, n - 1);
};

export type ViolinScale = "area" | "width";

export type ViolinGeometry = {
  plot: Rect;
  /** Value → frame px along the value axis. */
  value: Linear;
  slots: Band;
  /** The widest a half may be, px. */
  half: number;
  /** Each violin's spine (centre across the value axis), frame px. */
  spines: number[];
  /** Px per unit of density for each violin. */
  scales: number[];
  /** The grid's first and last value positions along the value axis. */
  from: number;
  to: number;
};

/**
 * Violins side by side: one slot per group, each mirrored about its spine. `area` scales every
 * violin by the same px per unit of density (each holds the same area, so a tight distribution is
 * wide and a spread one slim); `width` gives each violin the same widest point.
 */
export function violinGeometry(
  model: DensityModel,
  {
    width,
    height,
    insets,
    layout = "vertical",
    scale = "area",
    maxWidth = 120,
  }: {
    width: number;
    height: number;
    insets: Insets;
    layout?: DistributionLayout;
    scale?: ViolinScale;
    maxWidth?: number;
  },
): ViolinGeometry {
  const plot = plotRect({ width, height }, insets);
  const vertical = layout === "vertical";
  const value = vertical
    ? linear(model.domain, [plot.bottom, plot.top])
    : linear(model.domain, [plot.left, plot.right]);
  const across: [number, number] = vertical ? [plot.left, plot.right] : [plot.top, plot.bottom];
  const slots = band(model.curves.length, across, { paddingInner: 0.12, paddingOuter: 0.06 });
  const half = Math.max(2, Math.min(maxWidth, slots.bandwidth) / 2);
  const scales = model.peaks.map((p) => {
    const peak = scale === "width" ? p : model.peak;
    return peak > 0 ? half / peak : 0;
  });
  return {
    plot,
    value,
    slots,
    half,
    spines: model.curves.map((_, i) => settle(slots.centre(i))),
    scales,
    from: value(model.grid[0]),
    to: value(model.grid[model.grid.length - 1]),
  };
}

export type RidgelineGeometry = {
  plot: Rect;
  value: Linear;
  /** Each row's baseline (frame y), top row first. */
  baselines: number[];
  /** Px between baselines. */
  step: number;
  /** Px per unit of density for each row. */
  scales: number[];
  /** The row whose band holds a frame y (the band reaches one step above its baseline). */
  rowAt: (y: number) => number | null;
};

/**
 * Rows of densities sharing one x axis. Each row's tallest point may rise `overlap` steps above
 * its baseline (1 just touches the row above; more overlaps it). `area` keeps one scale for every
 * row, `width` fits each row's own peak to the same height.
 */
export function ridgelineGeometry(
  model: DensityModel,
  {
    width,
    height,
    insets,
    overlap = 1.5,
    scale = "area",
  }: {
    width: number;
    height: number;
    insets: Insets;
    overlap?: number;
    scale?: ViolinScale;
  },
): RidgelineGeometry {
  const plot = plotRect({ width, height }, insets);
  const value = linear(model.domain, [plot.left, plot.right]);
  const n = model.curves.length;
  const lift = Math.max(0.2, overlap);
  const step = n ? (plot.bottom - plot.top) / Math.max(1, n - 1 + lift) : 0;
  const baselines = model.curves.map((_, i) => settle(plot.top + (i + lift) * step));
  const tallest = lift * step;
  const scales = model.peaks.map((p) => {
    const peak = scale === "width" ? p : model.peak;
    return peak > 0 ? tallest / peak : 0;
  });
  const rowAt = (y: number) => {
    if (!n || y < plot.top - 8 || y > plot.bottom + 8) return null;
    return clamp(Math.ceil((y - baselines[0]) / (step || 1)), 0, n - 1);
  };
  return { plot, value, baselines, step, scales, rowAt };
}

/** Value ticks for a continuous axis: about `count` round values inside the domain. */
export function axisTicks(domain: readonly [number, number], count = 4): number[] {
  return niceTicks([domain[0], domain[1]], count).filter(
    (v) => v >= domain[0] - 1e-9 && v <= domain[1] + 1e-9,
  );
}

/** Ticks along a horizontal value axis that clear each other: drops every other one until the
 * labels fit, keeping the ends of the run. */
export function fitTicks(
  values: readonly number[],
  position: (value: number) => number,
  label: (value: number) => string,
  air = 14,
): number[] {
  let shown = [...values];
  for (let stride = 1; stride < values.length; stride++) {
    shown = values.filter((_, i) => i % stride === 0);
    let ok = true;
    for (let i = 1; i < shown.length; i++) {
      const a = shown[i - 1],
        b = shown[i];
      const gap =
        Math.abs(position(b) - position(a)) -
        (textWidth(label(a), TYPE.micro) + textWidth(label(b), TYPE.micro)) / 2;
      if (gap < air) ok = false;
    }
    if (ok) return shown;
  }
  return shown.slice(0, 1);
}

/** Values spread over a domain, about `count` stops on a round step: what the keyboard and the
 * pointer read along a continuous axis. */
export function stopsFor(domain: readonly [number, number], count = 60) {
  const span = domain[1] - domain[0];
  if (!(span > 0)) return [domain[0]];
  const raw = span / count;
  const power = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * power).find((s) => s >= raw) ?? 10 * power;
  const first = Math.ceil(domain[0] / step - 1e-9) * step;
  const out: number[] = [];
  for (let v = first; v <= domain[1] + step * 1e-9; v += step)
    out.push(Number(v.toFixed(Math.max(0, -Math.floor(Math.log10(step)) + 2))));
  return out;
}

/** Index of the nearest stop to a value. */
export function nearestStop(stops: readonly number[], value: number) {
  let best = 0;
  for (let i = 1; i < stops.length; i++)
    if (Math.abs(stops[i] - value) < Math.abs(stops[best] - value)) best = i;
  return best;
}

/* ——— References and axis labels ——— */

/** A reference on a distribution: a quantile (0.95 is p95), the mean or median, or a fixed value. */
export type DistributionReference =
  | { quantile: number; label?: string }
  | { stat: "mean" | "median"; label?: string }
  | { value: number; label?: string };

/** The mean of a binned distribution, each bin counted at its middle. */
export function binnedMean(bins: readonly Bin[]): number {
  let total = 0,
    sum = 0;
  for (const b of bins) {
    total += b.count;
    sum += (b.count * (b.from + b.to)) / 2;
  }
  return total ? sum / total : NaN;
}

/** A reference's value: exact from raw values when the histogram has them, else read from the
 * bins (interpolated inside the bin). */
export function referenceValue(
  model: Pick<HistogramModel, "sorted" | "bins">,
  reference: DistributionReference,
): number {
  if ("value" in reference) return reference.value;
  const q = "quantile" in reference ? reference.quantile : reference.stat === "median" ? 0.5 : NaN;
  if (model.sorted && model.sorted.length) {
    if ("stat" in reference && reference.stat === "mean")
      return model.sorted.reduce((a, b) => a + b, 0) / model.sorted.length;
    return quantileSortedLocal(model.sorted, q);
  }
  if ("stat" in reference && reference.stat === "mean") return binnedMean(model.bins);
  return binnedQuantileLocal(model.bins, q);
}

/** The reference's short name: p95, Median, Mean, or its own label. */
export function referenceName(reference: DistributionReference): string {
  if (reference.label) return reference.label;
  if ("quantile" in reference) {
    const p = reference.quantile * 100;
    return p === 50 ? "Median" : `p${Number(p.toFixed(1))}`;
  }
  if ("stat" in reference) return reference.stat === "mean" ? "Mean" : "Median";
  return "";
}

/**
 * Labels in one row that never overlap: each wants to be centred on `x`; in order of x, a label
 * that would touch the one before moves right, and the run moves back left from the right edge
 * when it overflows. Returns each label's left edge, in input order.
 */
export function dodgeLabels(
  items: readonly { x: number; width: number }[],
  [left, right]: readonly [number, number],
  gap = 6,
): number[] {
  const order = items.map((item, i) => ({ ...item, i })).sort((a, b) => a.x - b.x);
  const lefts = order.map((item) =>
    Math.max(left, Math.min(right - item.width, item.x - item.width / 2)),
  );
  for (let k = 1; k < order.length; k++)
    lefts[k] = Math.max(lefts[k], lefts[k - 1] + order[k - 1].width + gap);
  for (let k = order.length - 1; k >= 0; k--) {
    const limit =
      k === order.length - 1 ? right - order[k].width : lefts[k + 1] - gap - order[k].width;
    lefts[k] = Math.max(left, Math.min(lefts[k], limit));
  }
  const out = new Array<number>(items.length);
  order.forEach((item, k) => (out[item.i] = settle(lefts[k])));
  return out;
}

/** Which bins carry a value label at rest: `auto` the tallest (the mode), `ends` the first and
 * last non-empty bins, `all` every bin (taller first when they collide), `none` nothing. */
export function binLabelPriorities(heights: readonly number[], mode: LabelMode): number[] {
  const out = heights.map(() => 0);
  if (mode === "none" || !heights.length) return out;
  if (mode === "all") {
    const peak = Math.max(0, ...heights);
    return heights.map((h) => (h > 0 ? 1 + h / (peak || 1) : 0));
  }
  if (mode === "ends") {
    const first = heights.findIndex((h) => h > 0);
    let last = -1;
    heights.forEach((h, i) => {
      if (h > 0) last = i;
    });
    if (first >= 0) out[first] = 1;
    if (last >= 0) out[last] = 1;
    return out;
  }
  let best = -1;
  heights.forEach((h, i) => {
    if (h > 0 && (best < 0 || h > heights[best])) best = i;
  });
  if (best >= 0) out[best] = 1;
  return out;
}

/**
 * Sideways offsets for round marks along one line (outliers at nearly the same value): each takes
 * the smallest offset (0, +d, −d, +2d, …) that keeps it at least `2r` from every mark already
 * placed, so ties fan out instead of hiding one another. `pxs` are positions along the line.
 */
export function fanOut(pxs: readonly number[], r: number, limit = 3): number[] {
  const placed: { at: number; offset: number }[] = [];
  const d = r * 2.1;
  const order = pxs.map((px, i) => ({ px, i })).sort((a, b) => a.px - b.px);
  const out = new Array<number>(pxs.length).fill(0);
  for (const { px, i } of order) {
    const candidates = [0];
    for (let k = 1; k <= limit; k++) candidates.push(k * d, -k * d);
    let chosen = candidates[candidates.length - 1];
    for (const offset of candidates) {
      const clash = placed.some((p) => Math.hypot(p.at - px, p.offset - offset) < r * 2 * 0.98);
      if (!clash) {
        chosen = offset;
        break;
      }
    }
    placed.push({ at: px, offset: chosen });
    out[i] = settle(chosen);
  }
  return out;
}

/** The span a density is read per, so it lands on a readable number: the power of ten that splits
 * the axis into ten to a hundred steps (per day, per minute, per 100 ms, per $10K). */
export function densityStep(domain: readonly [number, number]): number {
  const span = Math.abs(domain[1] - domain[0]);
  if (!(span > 0)) return 1;
  return 10 ** Math.floor(Math.log10(span / 10));
}

/* ——— The liquid's surface, as the renderer's shader rebuilds it ——— */

/** Catmull-Rom through evenly spaced samples, one-sided at the ends: the curve the renderer's
 * shader rebuilds, so edges and liquid meet exactly. `t` is a fractional sample index. */
export function surfaceAt(samples: ArrayLike<number>, t: number): number {
  const n = samples.length;
  if (n === 0) return 0;
  if (n === 1) return samples[0];
  let i = Math.floor(t),
    f = t - i;
  if (i >= n - 1) {
    i = n - 2;
    f = 1;
  }
  if (i < 0) {
    i = 0;
    f = 0;
  }
  const a = samples[i],
    b = samples[i + 1];
  const before = i > 0 ? samples[i - 1] : 2 * a - b;
  const after = i + 2 < n ? samples[i + 2] : 2 * b - a;
  const m0 = (b - before) * 0.5,
    m1 = (after - a) * 0.5;
  const f2 = f * f,
    f3 = f2 * f;
  return (
    (2 * f3 - 3 * f2 + 1) * a + (f3 - 2 * f2 + f) * m0 + (-2 * f3 + 3 * f2) * b + (f3 - f2) * m1
  );
}

/** The pour's rounded leading edge (the shader's quarter ellipse), for a height above a floor that
 * sits `ext` px past the visible floor. */
export function pouredHeight(h: number, u: number, tip: number, nose: number, ext = 0): number {
  if (u > tip) return 0;
  if (nose <= 0.001) return h;
  const w = Math.max(0, Math.min(1, (tip - u) / nose));
  return Math.max(0, (h + ext) * Math.sqrt(w * (2 - w)) - ext);
}

/** What a density is read per, in words: "min", "10 ms", "$10K", "day". */
export function perLabel(step: number, format: ValueFormat): string {
  if (format.unit) return step === 1 ? format.unit : `${formatStep(step, format)} ${format.unit}`;
  return formatStep(step, format);
}
const formatStep = (step: number, format: ValueFormat) => {
  const currency = format.kind === "currency" || format.kind === "currencyCompact";
  const text = numberFormat({
    ...(currency ? { style: "currency", currency: "USD" } : {}),
    notation: step >= 10_000 ? "compact" : "standard",
    maximumFractionDigits: 6,
    minimumFractionDigits: 0,
  }).format(step);
  return text;
};

/** The fewest decimals (up to `most`) that write every value exactly: edges at 0, 1, 2 need none,
 * edges at 0.25 need two. */
export function edgeDecimals(values: readonly number[], most: number): number {
  let need = 0;
  for (const v of values) {
    let d = 0;
    while (d < most && Math.abs(Number(v.toFixed(d)) - v) > 1e-9) d++;
    need = Math.max(need, d);
  }
  return need;
}

/** Which category names show under narrow columns: every one when they fit, else every k-th, with
 * the focused one always shown and its crowding neighbours hidden. */
export function nameVisibility(
  count: number,
  step: number,
  widest: number,
  active: number | null = null,
  air = 8,
): boolean[] {
  const room = widest + air;
  const every = step > 0 ? Math.max(1, Math.ceil(room / step)) : 1;
  const visible = Array.from({ length: count }, (_, i) => i % every === 0);
  if (active !== null && active >= 0 && active < count) {
    for (let i = 0; i < count; i++)
      if (i !== active && Math.abs(i - active) * step < room) visible[i] = false;
    visible[active] = true;
  }
  return visible;
}
