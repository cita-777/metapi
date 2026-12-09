/*
Liquid Charts by Ojieame · https://liquid.ojieame.design · nathan@ojieame.design

Liquid Charts adaptation. Original foundation: Evil Charts by Gurbinder.
Upstream: ecbd6a5db7b25f9a7e070c02b2ef728c378eeb5c
MIT License

Copyright (c) 2026 Gurbinder
Copyright (c) 2026 NATEPAY, LLC (Liquid Charts additions)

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
 * The line family's layout maths: pure functions, no React and no DOM, so every decision the line
 * chart and the sparkline make (domains, geometry, paths with gaps, where focus and forecast split a
 * line, end labels, crosshair order, ticks and insets, summaries) can be unit-tested.
 *
 * Missing values are `null` everywhere: a null breaks the line instead of dropping to zero.
 */

import {
  linear,
  niceDomain,
  ticks as niceTicks,
  type Domain,
  type Linear,
} from "@/components/liquid-charts/liquid/core/scale";
import { curveLinear, curveMonotoneX, curveNatural, curveStepAfter } from "@visx/curve";
import { labelPriorities, type LabelMode } from "@/components/liquid-charts/liquid/core/labels";
import type { Insets, Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { area as areaShape, line as lineShape } from "@visx/shape";
import type { FigureKind } from "@/components/liquid-charts/liquid/core/figure";
import { numberFormat } from "@/components/liquid-charts/liquid/core/format";
import { clamp01 } from "@/components/liquid-charts/liquid/core/geometry";
export { dodge, type DodgeItem } from "@/components/liquid-charts/liquid/core/labels";

export type LineCurve = "linear" | "monotone" | "step" | "natural";
export type LineDensity = "tile" | "standard" | "hero";
export type LineFormat = {
  kind: FigureKind;
  decimals?: number;
  signed?: boolean;
  unit?: string;
  currency?: string;
};
export type LineRow = Record<string, unknown>;
/** A reading, or null where there is none (a gap in the line). */
export type Value = number | null;

/** A finite number, or null for anything else (missing, NaN, text). */
export const cell = (value: unknown): Value =>
  typeof value === "number" && Number.isFinite(value) ? value : null;

/** The `[series][index]` grid of values for `keys`. */
export function seriesValues(rows: readonly LineRow[], keys: readonly string[]): Value[][] {
  return keys.map((key) => rows.map((row) => cell(row[key])));
}

/** A stable id per point from its x label; repeated labels get a counter ("Mon", "Mon#2"), so a
 * point keeps its identity (and its spring) when the data updates. */
export function pointIds(labels: readonly string[]): string[] {
  const seen = new Map<string, number>();
  return labels.map((label) => {
    const n = (seen.get(label) ?? 0) + 1;
    seen.set(label, n);
    return n === 1 ? label : `${label}#${n}`;
  });
}

/* ——— Domains and geometry ——— */

/**
 * A value domain for lines. Lines don't need zero (a rate or a price reads truthfully without it),
 * so by default the domain hugs the values with a little air above and below, and rounds out to
 * ticks when that costs at most 15% more height. `extra` are values that must also fit
 * (references, band edges); `domain` wins outright.
 */
export function lineDomain(
  groups: readonly (readonly Value[])[],
  {
    includeZero = false,
    extra = [],
    domain,
    count = 4,
    air = 0.06,
  }: {
    includeZero?: boolean;
    extra?: readonly number[];
    domain?: readonly [number, number];
    count?: number;
    /** Share of the span added above and below before rounding. */
    air?: number;
  } = {},
): [number, number] {
  if (domain) return [domain[0], domain[1]];
  let lo = Infinity,
    hi = -Infinity;
  const take = (v: Value | undefined) => {
    if (v === null || v === undefined || !Number.isFinite(v)) return;
    if (v < lo) lo = v;
    if (v > hi) hi = v;
  };
  for (const group of groups) for (const v of group) take(v);
  for (const v of extra) take(v);
  if (lo > hi) return [0, 1];
  if (!includeZero && hi > lo) {
    const pad = (hi - lo) * air;
    // Air never pushes a positive series below zero, or a negative one above it.
    lo = lo >= 0 ? Math.max(0, lo - pad) : lo - pad;
    hi = hi <= 0 ? Math.min(0, hi + pad) : hi + pad;
    // Round out to ticks only when that costs little height; otherwise keep the snug domain
    // (ticks still fall on round values inside it), so the line uses the plot.
    const nice = niceDomain([lo, hi], { includeZero, count });
    return nice[1] - nice[0] <= (hi - lo) * 1.15 ? nice : [lo, hi];
  }
  return niceDomain([lo, hi], { includeZero, count });
}

/**
 * The `air` (a share of the value span, added each side) that leaves `px` of room beyond the
 * highest and lowest values in a plot `plotHeight` px tall: room for a value label. At least the
 * default 6%, at most 40%.
 */
export function labelAir(px: number, plotHeight: number): number {
  if (px <= 0 || plotHeight <= 0) return 0.06;
  const r = Math.min(0.3, px / plotHeight);
  return Math.max(0.06, Math.min(0.4, r / (1 - 2 * r)));
}

export type LineGeometry = {
  plot: Rect;
  /** Px between neighbouring points. */
  step: number;
  /** A point's x, frame px. */
  x: (index: number) => number;
  /** A value's y, frame px. */
  y: Linear;
  /** The nearest point to a px x, or null when there are no points. */
  indexAt: (px: number) => number | null;
};

/**
 * Points spread evenly from the plot's left edge to its right; one point sits in the middle. A
 * `view` (a window of data indices, fractional while it springs) spreads that window across the
 * plot instead: points outside it fall beyond the plot's edges, and `indexAt` only finds points
 * inside it.
 */
export function lineGeometry({
  count,
  width,
  height,
  insets,
  domain,
  view,
}: {
  count: number;
  width: number;
  height: number;
  insets: Insets;
  domain: Domain;
  /** The window of indices shown, [first, last]. Default every point. */
  view?: Domain | null;
}): LineGeometry {
  const plot: Rect = {
    left: insets.left,
    top: insets.top,
    right: Math.max(insets.left, width - insets.right),
    bottom: Math.max(insets.top, height - insets.bottom),
  };
  const span = plot.right - plot.left;
  const [v0, v1] = view && view[1] > view[0] ? view : [0, count - 1];
  const step = count > 1 ? span / (v1 - v0) : 0;
  const middle = (plot.left + plot.right) / 2;
  // The indices inside the window (all of them without one).
  const lo = Math.max(0, Math.ceil(v0 - 1e-6)),
    hi = Math.min(count - 1, Math.floor(v1 + 1e-6));
  return {
    plot,
    step,
    x: (index) => (count > 1 ? plot.left + (index - v0) * step : middle),
    y: linear(domain, [plot.bottom, plot.top]),
    indexAt: (px) => {
      if (count < 1) return null;
      if (count === 1) return 0;
      return Math.max(lo, Math.min(hi, Math.round(v0 + (px - plot.left) / step)));
    },
  };
}

/** The data indices a view shows, [first, last] (whole points inside it); every point without one. */
export function viewIndices(count: number, view?: Domain | null): [number, number] {
  if (count < 1) return [0, -1];
  if (!view || !(view[1] > view[0])) return [0, count - 1];
  const lo = Math.max(0, Math.ceil(view[0] - 1e-6)),
    hi = Math.min(count - 1, Math.floor(view[1] + 1e-6));
  return hi < lo ? [lo, lo] : [lo, hi];
}

/* ——— Paths ——— */

const CURVES = {
  linear: curveLinear,
  monotone: curveMonotoneX,
  // A step holds its value until the next point: the right reading for states (a price plan, a
  // rollout share) that change at a moment.
  step: curveStepAfter,
  natural: curveNatural,
} as const;

export type PathPoint = { x: number; y: number | null };
export type BandPoint = { x: number; lower: number | null; upper: number | null };

/** An SVG path through the points; a null y breaks it into separate runs. */
export function linePath(points: readonly PathPoint[], curve: LineCurve = "linear"): string {
  const generator = lineShape<PathPoint>({
    x: (p) => p.x,
    y: (p) => p.y ?? 0,
    defined: (p) => p.y !== null && Number.isFinite(p.y),
    curve: CURVES[curve],
  });
  return generator(points as PathPoint[]) ?? "";
}

/** A closed band between two edges (a confidence interval); a missing edge breaks it. */
export function bandPath(points: readonly BandPoint[], curve: LineCurve = "linear"): string {
  const generator = areaShape<BandPoint>({
    x: (p) => p.x,
    y0: (p) => p.lower ?? 0,
    y1: (p) => p.upper ?? 0,
    defined: (p) =>
      p.lower !== null && p.upper !== null && Number.isFinite(p.lower) && Number.isFinite(p.upper),
    curve: CURVES[curve],
  });
  return generator(points as BandPoint[]) ?? "";
}

/** Runs of consecutive values, as [first, last] index pairs. */
export function segments(values: readonly Value[]): [number, number][] {
  const runs: [number, number][] = [];
  let start = -1;
  values.forEach((v, i) => {
    if (v !== null) {
      if (start < 0) start = i;
    } else if (start >= 0) {
      runs.push([start, i - 1]);
      start = -1;
    }
  });
  if (start >= 0) runs.push([start, values.length - 1]);
  return runs;
}

/** Values with no neighbour on either side: a path can't draw them on its own. */
export const isolated = (values: readonly Value[]) =>
  segments(values)
    .filter(([a, b]) => a === b)
    .map(([a]) => a);

/** Path data for lone readings: a short level stroke through each, so a reading with no
 * neighbour still shows as a mark of the line itself (never a dot). */
export function loneMarks(points: readonly PathPoint[], half = 3): string {
  const lone = isolated(points.map((p) => p.y));
  return lone
    .map((i) => {
      const { x, y } = points[i];
      return `M${x - half},${y}L${x + half},${y}`;
    })
    .join("");
}

export function lastDefined(values: readonly Value[]): number | null {
  for (let i = values.length - 1; i >= 0; i--) if (values[i] !== null) return i;
  return null;
}

/** The y at any x along a polyline (linear between points); null in a gap or off either end. */
export function interpolateY(points: readonly PathPoint[], x: number): number | null {
  for (let i = 0; i < points.length; i++) {
    const p = points[i];
    if (p.y === null) continue;
    if (p.x === x) return p.y;
    const next = points[i + 1];
    if (next && next.y !== null && p.x < x && x < next.x)
      return p.y + ((next.y - p.y) * (x - p.x)) / (next.x - p.x);
  }
  return null;
}

/* ——— Splitting a line: entrance, focus and forecast ——— */

export type Interval = readonly [number, number];
export type LineClips = {
  /** Actual values up to the pointer: full strength. */
  solidLit: Interval;
  /** Actual values past the pointer: quieter. */
  solidQuiet: Interval;
  /** Forecast values up to the pointer: dashed. */
  dashedLit: Interval;
  /** Forecast values past the pointer: dashed and quieter. */
  dashedQuiet: Interval;
};

/**
 * Where each part of a line shows, as x intervals in frame px. A line draws up to `reveal` (its
 * entrance), at full strength up to `focus` and quieter after it (scrubbing), and solid up to
 * `forecast` and dashed after it. Null focus or forecast means none. Intervals may be empty
 * (equal ends); all stay within the padded plot.
 */
export function lineClips({
  left,
  right,
  reveal = Infinity,
  focus = null,
  forecast = null,
  pad = 6,
}: {
  left: number;
  right: number;
  reveal?: number;
  focus?: number | null;
  forecast?: number | null;
  pad?: number;
}): LineClips {
  const lo = left - pad;
  const hi = Math.max(lo, Math.min(right + pad, reveal));
  const f = focus ?? Infinity;
  const c = forecast ?? Infinity;
  const span = (a: number, b: number): Interval => {
    const start = Math.max(lo, Math.min(hi, a));
    return [start, Math.max(start, Math.min(hi, b))];
  };
  return {
    solidLit: span(lo, Math.min(c, f)),
    solidQuiet: span(f, c),
    dashedLit: span(c, f),
    dashedQuiet: span(Math.max(c, f), hi),
  };
}

/* ——— Focus ——— */

/** The series whose point at the focused index lies nearest the pointer's y; null when none has a
 * point there. `ys` are frame px (null for a gap or a hidden series). */
export function nearestSeries(ys: readonly (number | null)[], py: number): number | null {
  let best: number | null = null,
    distance = Infinity;
  ys.forEach((y, i) => {
    if (y === null) return;
    const d = Math.abs(y - py);
    if (d < distance) {
      distance = d;
      best = i;
    }
  });
  return best;
}

/** The crosshair's row order: the focused series first, then the rest by value, highest first,
 * and series with no value at this point last (in their own order). */
export function crosshairOrder(values: readonly Value[], focused: number | null = null): number[] {
  const order = values.map((_, i) => i).filter((i) => i !== focused);
  order.sort((a, b) => {
    const va = values[a],
      vb = values[b];
    if (va === null || vb === null) return va === null ? (vb === null ? a - b : 1) : -1;
    return vb - va || a - b;
  });
  return focused !== null && focused >= 0 && focused < values.length ? [focused, ...order] : order;
}

/* ——— End labels ——— */

/**
 * How the chart names its lines: `full` end labels (name and last value) at each line's right end,
 * `name` only when the values don't fit beside the plot, or `none` (a legend instead) when even the
 * names would take more than `share` of the width or can't stack in the plot's height.
 */
export function endLabelMode({
  width,
  plotHeight,
  count,
  full,
  name,
  rowHeight = 18,
  share = 0.3,
}: {
  width: number;
  plotHeight: number;
  count: number;
  /** The widest name-and-value label, px. */
  full: number;
  /** The widest name alone, px. */
  name: number;
  rowHeight?: number;
  share?: number;
}): "full" | "name" | "none" {
  if (count < 1 || width <= 0) return "none";
  if (count * rowHeight + (count - 1) * 2 > plotHeight) return "none";
  const room = width * share;
  if (full + 14 <= room) return "full";
  if (name + 14 <= room) return "name";
  return "none";
}

/* ——— Value labels ——— */

/** Which side a value label takes: under a dip (a local low, or the lowest value), above
 * everything else, so it never sits on its own line. */
export function labelSide(values: readonly Value[], index: number): "above" | "below" {
  const v = values[index];
  if (v === null) return "above";
  const prev = values[index - 1] ?? null,
    next = values[index + 1] ?? null;
  if (prev === null && next === null) return "above";
  return (prev === null || v < prev) && (next === null || v < next) ? "below" : "above";
}

/**
 * Which points carry a value label, as priorities (0 hides): `labelPriorities` over the actual
 * readings only. Forecast values never take one, `latest` means the last actual reading (not the
 * end of the axis when a month is still running), and `skipLatest` drops it where an end label
 * already carries it.
 */
export function valueLabelPlan(
  values: readonly Value[],
  {
    mode,
    forecastFrom = null,
    skipLatest = false,
  }: { mode: LabelMode; forecastFrom?: number | null; skipLatest?: boolean },
): number[] {
  const actual = values.map((v, i) => (forecastFrom !== null && i >= forecastFrom ? null : v));
  const end = lastDefined(actual);
  const priorities = new Array<number>(values.length).fill(0);
  if (end === null) return priorities;
  labelPriorities(
    actual.slice(0, end + 1).map((v) => (v === null ? NaN : v)),
    mode,
    null,
  ).forEach((p, i) => (priorities[i] = p));
  if (skipLatest) priorities[end] = 0;
  return priorities;
}

/** The last actual reading's index: forecast values don't count. */
export const latestActual = (values: readonly Value[], forecastFrom: number | null = null) =>
  lastDefined(forecastFrom === null ? values : values.slice(0, Math.max(0, forecastFrom)));

/** Which event names show along the top: in the given order, each one that would touch a name
 * already shown (within `gap` px) is left off. Its hairline stays; the tooltip names it. */
export function eventLabelVisibility(
  items: readonly { x: number; width: number }[],
  gap = 6,
): boolean[] {
  const shown: { left: number; right: number }[] = [];
  return items.map(({ x, width }) => {
    const box = { left: x - width / 2, right: x + width / 2 };
    if (shown.some((other) => box.left < other.right + gap && other.left < box.right + gap))
      return false;
    shown.push(box);
    return true;
  });
}

/* ——— Axes ——— */

/** Which x labels show when they would collide: every `step`-th one counted back from the latest,
 * so the most recent date always reads. The focused one always shows, and shown labels too close
 * to it step aside while it does. */
export function xLabelVisibility(
  count: number,
  slotStep: number,
  labelWidth: number,
  active: number | null = null,
  air = 14,
): boolean[] {
  const room = labelWidth + air;
  const every = slotStep > 0 ? Math.max(1, Math.ceil(room / slotStep)) : count > 1 ? count : 1;
  const visible = Array.from({ length: count }, (_, i) => (count - 1 - i) % every === 0);
  if (active !== null && active >= 0 && active < count) {
    for (let i = 0; i < count; i++)
      if (i !== active && visible[i] && Math.abs(i - active) * slotStep < room) visible[i] = false;
    visible[active] = true;
  }
  return visible;
}

/** About `count` round ticks inside the domain. */
export const lineTicks = (domain: Domain, count = 4) => niceTicks(domain, count);

const decimalsFor = (step: number) =>
  step > 0 && Number.isFinite(step)
    ? Math.max(0, Math.min(4, Math.ceil(-Math.log10(step) - 1e-9)))
    : 0;

/**
 * Tick labels for a value axis, with just enough decimals to tell neighbouring ticks apart:
 * percents in whole or tenth percents, large numbers and prices compact ("12K", "$1.2M"), a unit
 * after the number, and a true minus.
 */
export function tickFormatter(
  format: LineFormat,
  ticks: readonly number[],
): (value: number) => string {
  const step = ticks.length > 1 ? Math.abs(ticks[1] - ticks[0]) : Math.abs(ticks[0] ?? 1) || 1;
  const peak = ticks.reduce((m, t) => Math.max(m, Math.abs(t)), 0);
  const { kind, unit } = format;
  let number: Intl.NumberFormat;
  if (kind === "percent") {
    const d = decimalsFor(step * 100);
    number = numberFormat({
      style: "percent",
      minimumFractionDigits: d,
      maximumFractionDigits: d,
    });
  } else {
    const currency = kind === "currency" || kind === "currencyCompact";
    const compact =
      kind === "compact" ||
      kind === "currencyCompact" ||
      (kind === "currency" && peak >= 10000) ||
      (kind === "number" && peak >= 10000);
    const scale = !compact ? 1 : peak >= 1e9 ? 1e9 : peak >= 1e6 ? 1e6 : peak >= 1e3 ? 1e3 : 1;
    const d = decimalsFor(step / scale);
    number = numberFormat({
      ...(currency ? { style: "currency", currency: "USD" } : {}),
      ...(compact ? { notation: "compact" } : {}),
      minimumFractionDigits: d,
      maximumFractionDigits: d,
    });
  }
  return (value) => {
    const text = number.format(Math.abs(value));
    return `${value < 0 ? "−" : ""}${text}${unit ? ` ${unit}` : ""}`;
  };
}

/** A value as plain text for screen readers, tables and summaries ("3.4%", "412 ms", "−$6.2K");
 * a gap reads "no data". */
export function formatValue(value: Value, format: LineFormat): string {
  if (value === null || !Number.isFinite(value)) return "no data";
  const decimals = format.decimals ?? 0;
  const { kind } = format;
  const currency = kind === "currency" || kind === "currencyCompact";
  const compact = kind === "compact" || kind === "currencyCompact";
  const text = numberFormat({
    ...(kind === "percent" ? { style: "percent" } : {}),
    ...(currency ? { style: "currency", currency: "USD" } : {}),
    ...(compact
      ? { notation: "compact", minimumFractionDigits: 0, maximumFractionDigits: decimals }
      : { minimumFractionDigits: decimals, maximumFractionDigits: decimals }),
  }).format(Math.abs(value));
  const sign = value < 0 ? "−" : format.signed && value > 0 ? "+" : "";
  return `${sign}${text}${format.unit ? ` ${format.unit}` : ""}`;
}

/**
 * A change against a comparison. Rates change in percentage points ("+0.31 pts"), since a relative
 * change of a percentage misleads; everything else changes relatively ("+12.4%"). `value` carries
 * the direction. Null when either side is missing or the comparison is zero (for relative change).
 */
export function changeAgainst(
  current: Value,
  previous: Value,
  format: LineFormat,
): { value: number; text: string } | null {
  if (current === null || previous === null) return null;
  const sign = (v: number) => (v < 0 ? "−" : "+");
  if (format.kind === "percent") {
    const points = (current - previous) * 100;
    // As many decimals as the readings themselves carry, at least one.
    const places = Math.max(1, format.decimals ?? 1);
    return { value: points, text: `${sign(points)}${Math.abs(points).toFixed(places)} pts` };
  }
  if (previous === 0) return null;
  const change = (current - previous) / Math.abs(previous);
  return { value: change, text: `${sign(change)}${Math.abs(change * 100).toFixed(1)}%` };
}

/* ——— Text estimates ——— */

/* Advance widths in em for Sofia Sans Semi Condensed, measured in the browser and rounded up, so
 * estimates err towards room. (Shared with the bar family; a core request.) */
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

/** An estimate of a `Figure`'s width: its currency sign, percent, compact suffix and unit are set
 * at 0.7 em. */
export function figureWidth(text: string, size: number): number {
  let px = 0;
  for (const char of text) px += textWidth(char, /[$%KMBa-z]/.test(char) ? size * 0.7 : size);
  return px;
}

/** Type sizes of the roles the chart uses. */
export const TYPE = { micro: 11.5, caption: 12.5, label: 13, figure: 14 } as const;

/* ——— Insets ——— */

export const DENSITY = {
  tile: { height: 132, ticks: 2, stroke: 1.75 },
  standard: { height: 264, ticks: 4, stroke: 2 },
  hero: { height: 340, ticks: 5, stroke: 2.5 },
} as const satisfies Record<LineDensity, { height: number; ticks: number; stroke: number }>;

/**
 * Insets that fit the axes and labels: the widest tick on the left, end labels (if any) on the
 * right, room above the plot for value labels or event names, and a line of x labels below. Tiles
 * keep only a small margin for the stroke and markers.
 */
export function lineInsets({
  ticks,
  density = "standard",
  endLabels = 0,
  labels = false,
  events = false,
  axis = true,
}: {
  /** Formatted tick labels. */
  ticks: readonly string[];
  density?: LineDensity;
  /** The widest end label, px, or 0 for none. */
  endLabels?: number;
  /** Value labels may sit above the highest point. */
  labels?: boolean;
  /** Event names sit above the plot. */
  events?: boolean;
  /** X labels under the plot. */
  axis?: boolean;
}): Insets {
  const right = endLabels > 0 ? Math.ceil(endLabels) + 16 : density === "tile" ? 6 : 14;
  if (density === "tile") return { left: 6, right, top: labels ? 22 : 8, bottom: axis ? 22 : 8 };
  const widest = ticks.reduce((w, t) => Math.max(w, textWidth(t, TYPE.micro)), 0);
  return {
    left: Math.max(30, Math.ceil(widest) + 14),
    right,
    top: Math.max(labels ? 30 : 14, events ? 28 : 0),
    bottom: axis ? 30 : 10,
  };
}

/* ——— Motion ——— */

export type Spring = { value: number; velocity: number };

/**
 * One step of the springs every line uses between data updates (stiffness 150, damping 24: quick,
 * with the faintest settle). Returns true while it is still moving; it snaps to the target once
 * it is within a tenth of a px and nearly still.
 */
export function springStep(spring: Spring, target: number, dt: number): boolean {
  spring.velocity += (150 * (target - spring.value) - 24 * spring.velocity) * dt;
  spring.value += spring.velocity * dt;
  if (Math.abs(target - spring.value) < 0.1 && Math.abs(spring.velocity) < 0.5) {
    spring.value = target;
    spring.velocity = 0;
    return false;
  }
  return true;
}

/** The draw-in's progress at `elapsed` s: an ease in and out over `duration` after `delay`. */
export function drawProgress(elapsed: number, duration = 1.1, delay = 0.12): number {
  const t = clamp01((elapsed - delay) / duration);
  return t < 0.5 ? 4 * t ** 3 : 1 - (-2 * t + 2) ** 3 / 2;
}

/* ——— Sparklines ——— */

/** A sparkline's domain: its own low to high with a little air, so a tiny line uses its height;
 * `extra` (band edges) must fit too. A flat line sits in the middle. */
export function sparkDomain(
  values: readonly Value[],
  extra: readonly number[] = [],
): [number, number] {
  let lo = Infinity,
    hi = -Infinity;
  for (const v of [...values, ...extra])
    if (v !== null && Number.isFinite(v)) {
      lo = Math.min(lo, v);
      hi = Math.max(hi, v);
    }
  if (lo > hi) return [0, 1];
  const span = hi - lo || Math.max(Math.abs(hi) * 0.1, 1);
  const pad = span * 0.12;
  return hi === lo ? [lo - span / 2, hi + span / 2] : [lo - pad, hi + pad];
}

/** The indices of a series' first, last, lowest and highest values (first occurrence wins). */
export function extremes(values: readonly Value[]) {
  let first: number | null = null,
    last: number | null = null,
    min: number | null = null,
    max: number | null = null;
  values.forEach((v, i) => {
    if (v === null) return;
    if (first === null) first = i;
    last = i;
    if (min === null || v < (values[min] as number)) min = i;
    if (max === null || v > (values[max] as number)) max = i;
  });
  return { first, last, min, max } as {
    first: number | null;
    last: number | null;
    min: number | null;
    max: number | null;
  };
}

/** A sparkline in words, for its accessible name: where it went, and its low and high. */
export function sparkSummary(
  values: readonly Value[],
  { format, labels }: { format: LineFormat; labels?: readonly string[] },
): string {
  const { first, last, min, max } = extremes(values);
  if (first === null || last === null || min === null || max === null) return "No data.";
  const f = (i: number) => formatValue(values[i], format);
  const at = (i: number) => (labels?.[i] ? ` on ${labels[i]}` : "");
  if (first === last) return `One reading: ${f(first)}${at(first)}.`;
  const a = values[first] as number,
    b = values[last] as number;
  if (values[min] === values[max]) return `Flat at ${f(first)}.`;
  const change = changeAgainst(b, a, format);
  const direction = b > a ? "up" : b < a ? "down" : "level";
  const how =
    change && direction !== "level"
      ? ` (${direction} ${change.text.replace(/^[+−]/, "")})`
      : direction === "level"
        ? " (level)"
        : "";
  return `From ${f(first)} to ${f(last)}${how}. Low ${f(min)}${at(min)}, high ${f(max)}${at(max)}.`;
}
