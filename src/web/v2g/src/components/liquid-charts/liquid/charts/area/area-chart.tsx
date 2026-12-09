"use client";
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

import {
  areaInsets,
  areaLabelPlan,
  areaModel,
  firstLabelGiveWay,
  areaStyle,
  cell,
  DENSITY,
  figureWidth,
  formatValue,
  gradientAt,
  liquidTooltipPosition,
  mix,
  nearestIndex,
  rgbCss,
  seriesValues,
  surfaceCeiling,
  surfaceFloor,
  textWidth,
  tickFormatter,
  timeTickFormat,
  timeTitleFormat,
  timeValue,
  TYPE,
  valueTicks,
  xLabelVisibility,
  xPositions,
  type AreaDensity,
  type AreaFormat,
  type AreaMeasure,
  type AreaMode,
  type AreaRow,
  type AreaStack,
} from "./layout";
import {
  axisTicks,
  ChartFrame,
  ChartState,
  cssToRgb,
  Figure,
  FocusMarker,
  GRAPHITE,
  LIFT,
  noop,
  plotRect,
  seriesColours,
  timeTicks as calendarTicks,
  useActive,
  useChartFrame,
  useValueLabels,
  ValueLabel,
  KeyValue,
  type ChartConfig,
  type Insets,
  type LabelMode,
  type Rect,
  type Rgb,
  type Theme,
  type ValueAxis as AxisMode,
  type ValueLabelRequest,
} from "@/components/liquid-charts/liquid/core";
import {
  Fragment,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
  type RefObject,
} from "react";
import {
  AreaTooltipCard,
  Bands,
  Marks,
  moveMarker,
  place,
  plain,
  ValueAxis,
  valueToY,
  warnOnce,
  XAxis,
} from "./parts";
import { useLiquidArea, type AreaFrame, type AreaScene } from "./use-liquid-area";
import { sampledAreaIssue, type AreaSampledInput } from "./sampled-boundaries";
import { BrushStrip, useSpringValues } from "@/components/liquid-charts/liquid/zoom";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { AreaVariantChart } from "./area-variant-chart";
import type { LayersFrame } from "./use-liquid-layers";
import type { StreamOffset } from "./variants";
import "./area-chart.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-area-chart-");

/** The most value labels an area mounts: more never fit across a plot without colliding. */
const LABEL_POOL = 12;
/**
 * The points whose value labels can show, in order: the label plan's candidates (the best, worst
 * and latest in `auto`; every point in `all`), at most LABEL_POOL of them, taken by priority and
 * spaced so a dense `all` keeps labels across the plot instead of a cluster at its peak. The rest
 * are never mounted: a figure per point cost a year of daily orders some 60,000 elements.
 */
function labelPool(priorities: readonly number[], offset: number) {
  const order = priorities
    .flatMap((priority, i) => (priority > 0 ? [i] : []))
    .sort((a, b) => priorities[b] - priorities[a] || a - b);
  const gap = order.length > LABEL_POOL ? priorities.length / (LABEL_POOL * 2) : 0;
  const pool: number[] = [];
  for (const i of order) {
    if (pool.length >= LABEL_POOL) break;
    if (gap && pool.some((j) => Math.abs(j - i) < gap)) continue;
    pool.push(i);
  }
  return pool.map((i) => i + offset).sort((a, b) => a - b);
}

export type AreaTone = "neutral" | "good" | "bad" | "accent";
/** A value to mark across the plot (a capacity, a target), or a band between two values. Quiet,
 * flat and with the axes: references never fill. */
export type AreaReference =
  | { value: number; label?: ReactNode; tone?: AreaTone; dashed?: boolean }
  | { from: number; to: number; label?: ReactNode; tone?: AreaTone };
/** A moment at a point (a deploy, a cleanup): a hairline with a small tag above the plot. */
export type AreaEvent = { index: number; label?: ReactNode; tone?: AreaTone };
/** A threshold the area fills from: above it in one config key's colour, below it in another's,
 * split exactly where the line crosses. */
export type AreaThreshold = {
  value: number;
  /** Config keys for the colours above and below. */
  above: string;
  below: string;
  /** Which side is good news, for the tooltip's wording and colour. Default "above". */
  better?: "above" | "below";
  /** The threshold's name on its line and in the tooltip ("Break-even"). */
  label?: string;
};

/** A brush on an overview of the whole series, choosing the window the chart shows. */
export type AreaBrush = {
  /** The window shown, controlled: its first and last data index; null for everything. */
  range?: readonly [number, number] | null;
  /** The starting window when uncontrolled. Default everything. */
  defaultRange?: readonly [number, number] | null;
  /** Every change, live while dragging; null when cleared. */
  onRangeChange?: (range: [number, number] | null) => void;
  /** The fewest points the window holds. Default 5 (or every point, when there are fewer). */
  minPoints?: number;
  /** The overview strip's height, px. Default 60. */
  height?: number;
  /** The overview's accessible name. Default "Choose the range shown". */
  label?: string;
};

export type AreaChartProps<Row extends AreaRow> = {
  data: readonly Row[];
  /** Optional explicit filled geometry. Original anchors correspond one-to-one
   * with data. Use with a classic Area, without brush, threshold or stream. */
  sampled?: AreaSampledInput;
  /** Native animation frames for labels and tooltips; no independent clock needed. */
  onFrame?: (frame: AreaFrame) => void;
  /** Classic Area draw outcome, separate from frame geometry notifications. */
  onPaint?: (painted: boolean) => void;
  /** For data an adapter has already laid out in px (a host chart's geometry): a name for the
   * values it laid them out from. Data that changes while this stays the same is a resize, and the
   * liquid lands on the new layout at once, as this chart's own resize does: no spring, ripple or
   * splash. Unset (the default), every change of data springs. Classic Area only. */
  valuesKey?: string;
  /** Stream/threshold animation frames. */
  onLayersFrame?: (frame: LayersFrame) => void;
  /** Series colours and names; colours come only from here. Several colours make a gradient
   * along the x axis. */
  config: ChartConfig;
  /** The field each point is placed by. */
  xKey: keyof Row & string;
  /** `time` places points by their time (Dates, ms or date strings) with round UTC ticks;
   * `category` spreads them evenly. Default: `time` when the first x is a Date. */
  xType?: "category" | "time";
  /** The short name under each point ("Mon", "Oct 12"). */
  xLabel?: (row: Row, index: number) => string;
  /** The long name for the tooltip and screen readers ("Monday, October 12"). */
  xTitle?: (row: Row, index: number) => string;
  /** Fields to draw, bottom of the stack first; up to three pour as liquid. Default: every config
   * key except `xKey` and the range fields. */
  series?: readonly (keyof Row & string)[];
  /** With several series: stacked amounts (default), each one's share of the total, or a
   * streamgraph (`stream`: layers about a moving baseline, centred, ordered inside out). */
  stack?: AreaStack | "stream";
  /** A stream's baseline: `wiggle` (default) keeps each layer's slope small; `silhouette`
   * centres the total on zero. */
  streamOffset?: StreamOffset;
  /** Fill from a threshold instead of zero, in two colours (one series). */
  threshold?: AreaThreshold;
  /** A range (min to max) drawn as a translucent flat band: uncertainty stays quiet. */
  range?: { min: keyof Row & string; max: keyof Row & string; label?: string };
  /** The first projected point. From the last actual point on, the liquid is etched and the
   * tooltip says "Projected". */
  projectedFrom?: number;
  references?: readonly AreaReference[];
  events?: readonly AreaEvent[];
  /** What the numbers are. Rates, averages, prices and indices draw as a line, never filled. */
  measure?: AreaMeasure;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: AreaDensity;
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  labels?: LabelMode;
  /** The value that matters, set larger in the first ink with a short note under it ("Highest
   * month"), when the label mode shows its label (`ends` for a latest, say). */
  callout?: { index: number; note?: ReactNode };
  tooltip?: boolean;
  format?: AreaFormat;
  /** Value tick labels; derived from `format` by default. */
  tickFormat?: (value: number) => string;
  /** The value axis: every tick (`full`, the default), quiet hairlines with the unit on the top
   * tick only, or `none` when the area's values are labelled. */
  valueAxis?: AxisMode;
  /** A fixed value domain. A low end above zero is a non-zero baseline, so the chart draws a line. */
  domain?: readonly [number, number];
  insets?: Partial<Insets>;
  /** Forces flat filled areas, or liquid against the style rules (with a warning). */
  material?: "liquid" | "flat";
  /** An overview strip under the chart (a thin liquid area of the whole series) with a brush that
   * chooses the window shown; the x and value domains spring to each window. Stacked, 100% and
   * single areas; not streams or thresholds. `true` starts with everything. */
  brush?: boolean | AreaBrush;
  /** The value and x axes (and references). Off for a bare area, such as an overview. Default
   * true. */
  axes?: boolean;
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  /** Change to replay the pour. */
  replay?: number;
  /** The chart's accessible name. */
  label: string;
  /** One sentence for the focused point, read aloud. */
  describe?: (index: number) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.56, 0.56];
const WHITE: Rgb = [1, 1, 1];

/**
 * A liquid area for any data, size and scale: one series poured from a zero baseline, up to three
 * stacked layers each in its own tint, their shares (100%), a streamgraph of any number of layers,
 * or a threshold area in two colours. See `ClassicAreaChart` and `AreaVariantChart`.
 */
export function AreaChart<Row extends AreaRow>(props: AreaChartProps<Row>) {
  if (props.sampled) {
    const issue = sampledAreaIssue(props.sampled);
    if (issue) throw new Error(issue);
    if (props.sampled.anchors.length !== props.data.length)
      throw new Error("Sampled Area anchors must match data rows.");
    const keys =
      props.series ??
      Object.keys(props.config).filter(
        (key) => key !== props.xKey && key !== props.range?.min && key !== props.range?.max,
      );
    if (props.sampled.tops.length !== keys.length)
      throw new Error("Sampled Area boundaries must match series.");
    if (props.brush || props.threshold || props.stack === "stream")
      throw new Error(
        "Sampled Area supplies its own boundaries; brush, threshold and stream are not combined with it.",
      );
  }
  // The variants keep their own engines; switching between them remounts the chart.
  if (props.threshold || props.stack === "stream") return <AreaVariantChart {...props} />;
  return <ClassicAreaChart {...props} />;
}

/**
 * The classic liquid area for any data, size and scale: one series poured from a zero baseline, up to three
 * stacked layers each in its own tint, or their shares (100%). It pours on entrance, ripples
 * towards the pointer and springs between data; a projected stretch is etched in the same liquid;
 * a range band, references and events stay flat and quiet. A rate, an average or a non-zero
 * baseline is drawn as a line (and says why in development); without WebGL the areas draw flat
 * with the same labels, tooltip and keyboard.
 */
function ClassicAreaChart<Row extends AreaRow>({
  data,
  sampled,
  onFrame: notifyFrame,
  onPaint,
  valuesKey,
  config,
  xKey,
  xType,
  xLabel,
  xTitle,
  series,
  stack: stackProp = "stacked",
  range,
  projectedFrom,
  references = [],
  events = [],
  measure,
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  labels = "auto",
  callout,
  tooltip = true,
  format = { kind: "number" },
  tickFormat,
  valueAxis = "full",
  domain,
  insets: insetOverrides,
  material,
  brush: brushProp,
  axes = true,
  loading = false,
  empty,
  error,
  replay = 0,
  label,
  describe,
  className,
}: AreaChartProps<Row>) {
  const theme = usePageTheme(themeProp);
  const stack: AreaStack = stackProp === "stream" ? "stacked" : stackProp;
  const brush: AreaBrush | null = brushProp ? (brushProp === true ? {} : brushProp) : null;
  const [innerRange, setInnerRange] = useState<readonly [number, number] | null>(
    brush?.defaultRange ?? null,
  );
  const root = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const brushed = !!brush;
  useLayoutEffect(() => {
    const element = root.current;
    if (!element || !brushed) return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(element);
    return () => observer.disconnect();
  }, [brushed]);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);
  const marker = useRef<HTMLSpanElement>(null);
  const newest = useRef<HTMLSpanElement>(null);
  const plotRef = useRef<HTMLDivElement>(null);

  const frameHeight = height ?? DENSITY[density].height;
  const keys: readonly string[] =
    series ??
    Object.keys(config).filter((key) => key !== xKey && key !== range?.min && key !== range?.max);
  const layers = keys.length;
  const values = seriesValues(data, keys);
  const count = data.length;
  const timed = (xType ?? (data[0]?.[xKey] instanceof Date ? "time" : "category")) === "time";
  const times = timed ? data.map((row) => timeValue(row[xKey])) : null;
  const span = times && count > 1 ? Math.abs(times[count - 1] - times[0]) : 0;
  const rangeLo = range ? data.map((row) => cell(row[range.min])) : null;
  const rangeHi = range ? data.map((row) => cell(row[range.max])) : null;
  const referenceValues = references.flatMap((r) => ("value" in r ? [r.value] : [r.from, r.to]));

  // The style first: a line does not keep zero in its domain.
  const negative = values.some((row) => row.some((v) => v < 0));
  const { mode: policyMode, style } = areaStyle({
    measure,
    format,
    stack,
    series: layers,
    negative,
    floor: domain ? domain[0] : 0,
    references: references.length > 0 || !!range,
    density,
    material,
  });
  // Sampled input (an adapter's host geometry) keeps the native policy: where this chart draws a
  // line or flat, so does the adapter (docs/ADAPTERS.md, the parity rule).
  const mode = policyMode;
  const line = mode === "line";
  const percent = stack === "percent" && layers > 1 && !line;
  const ticksWanted = DENSITY[density].ticks;
  const model = areaModel({
    values,
    stack: line ? "none" : percent ? "percent" : "stacked",
    domain,
    extra: [
      ...referenceValues,
      ...(rangeHi ?? []).filter(Number.isFinite),
      ...(sampled
        ? sampled.runs.flatMap((run) => [...run.tops.flat(), ...run.baselines.flat()])
        : []),
    ],
    zero: !line,
    tickCount: ticksWanted,
  });
  const top = layers - 1;

  /* ——— The brushed window: which points show, and the domains springing to them ——— */
  const minPoints = Math.max(2, Math.min(count, brush?.minPoints ?? 5));
  const rawRange = brush ? (brush.range === undefined ? innerRange : brush.range) : null;
  const pin = (v: number) => Math.max(0, Math.min(count - 1, Math.round(v)));
  const windowRange: [number, number] | null =
    rawRange && count > 1
      ? [pin(Math.min(rawRange[0], rawRange[1])), pin(Math.max(rawRange[0], rawRange[1]))]
      : null;
  const setRange = (next: [number, number] | null) => {
    if (brush?.range === undefined) setInnerRange(next);
    brush?.onRangeChange?.(next);
  };
  const windowed = !!windowRange && (windowRange[0] > 0 || windowRange[1] < count - 1);
  const [lo, hi] = windowed ? windowRange! : [0, count - 1];
  // The x the brush and the view run over: time where the points are placed by time, else index.
  const byTime =
    !!times &&
    count > 1 &&
    Number.isFinite(times[0]) &&
    Number.isFinite(times[count - 1]) &&
    times[count - 1] !== times[0];
  const xOf = (i: number) => (byTime ? times![i] : i);
  const x0 = count ? xOf(0) : 0,
    x1 = count ? xOf(count - 1) : 1;
  // The value domain fits the window; the stack itself stays whole, so the liquid never re-pours.
  const windowDomain = windowed
    ? areaModel({
        values: values.map((row) => row.map((v, i) => (i >= lo && i <= hi ? v : NaN))),
        stack: line ? "none" : percent ? "percent" : "stacked",
        domain,
        extra: [...referenceValues, ...(rangeHi ?? []).filter(Number.isFinite)],
        zero: !line,
        tickCount: ticksWanted,
      }).domain
    : model.domain;
  const view0 = windowed ? xOf(lo) : x0,
    view1 = windowed ? xOf(hi) : x1;
  const spanOf = Math.abs(windowDomain[1] - windowDomain[0]) || 1;
  const spring = useSpringValues(
    brush ? [view0, view1, windowDomain[0], windowDomain[1]] : [0, 0, 0, 0],
    {
      rest: [
        Math.abs(x1 - x0) * 1e-5 || 1e-6,
        Math.abs(x1 - x0) * 1e-5 || 1e-6,
        spanOf * 1e-4,
        spanOf * 1e-4,
      ],
    },
  );
  const view: [number, number] = brush ? [spring.values[0], spring.values[1]] : [x0, x1];
  const shownDomain: [number, number] = brush ? [spring.values[2], spring.values[3]] : model.domain;
  const zoomedNow =
    !!brush &&
    x1 > x0 &&
    view[1] > view[0] &&
    (view[0] > x0 + (x1 - x0) * 1e-5 || view[1] < x1 - (x1 - x0) * 1e-5);

  const targetTicks = valueTicks(windowDomain, ticksWanted);
  const ticks = brush ? valueTicks(shownDomain, ticksWanted) : targetTicks;
  const valueFormat: AreaFormat = percent ? { kind: "percent", decimals: 0 } : format;
  const formatTick = axisTicks(
    targetTicks,
    tickFormat ?? tickFormatter(valueFormat, windowDomain, targetTicks),
    valueAxis,
  );
  const insets: Insets = {
    ...areaInsets({
      ticks: targetTicks.map(formatTick),
      labels,
      density,
      events: events.length > 0,
    }),
    ...insetOverrides,
  };
  // A zoomed view stretches the whole series over a wider, virtual plot whose visible stretch is
  // the real one; the liquid is cut at the real plot's edges.
  const plotWidth = Math.max(1, width - insets.left - insets.right);
  const sceneInsets: Insets =
    zoomedNow && width
      ? {
          ...insets,
          left: insets.left - ((view[0] - x0) / (view[1] - view[0])) * plotWidth,
          right: insets.right - ((x1 - view[1]) / (view[1] - view[0])) * plotWidth,
        }
      : insets;

  // Names follow the span in view: a brushed window of days reads days, not months.
  const nameSpan = brush ? Math.abs(view1 - view0) : span;
  const shortFormat = times ? timeTickFormat(nameSpan) : null;
  const titleFormat = times ? timeTitleFormat(nameSpan) : null;
  const shortName = (i: number) =>
    xLabel?.(data[i], i) ??
    (times && shortFormat ? shortFormat(times[i]) : String(data[i]?.[xKey] ?? ""));
  const title = (i: number) =>
    xTitle?.(data[i], i) ?? (times && titleFormat ? titleFormat(times[i]) : shortName(i));
  const seriesName = (key: string) => config[key]?.label ?? key;
  const colours = keys.map((key) =>
    seriesColours(config, key, theme).map((colour) => cssToRgb(colour) ?? FALLBACK),
  );
  const swatch = (k: number) => rgbCss(gradientAt(colours[k] ?? [], 0.7));
  const projected = (i: number) =>
    projectedFrom !== undefined && Number.isFinite(projectedFrom) && i >= projectedFrom;

  const warnings = style.warnings
    .map((warning) =>
      warning.rule === "liquid-needs-an-amount" && line
        ? `${warning.message} Drawn as a line.`
        : warning.message,
    )
    .join("\n");
  useEffect(() => {
    if (process.env.NODE_ENV === "production" || !warnings) return;
    for (const message of warnings.split("\n")) warnOnce(`AreaChart “${label}”: ${message}`);
  }, [warnings, label]);

  /* ——— States ——— */
  const state = error
    ? "error"
    : loading
      ? "loading"
      : !model.present.some(Boolean)
        ? "empty"
        : null;
  if (state)
    return (
      <ChartFrame
        credit={<LiquidCredit />}
        theme={theme}
        height={frameHeight}
        insets={insets}
        count={1}
        active={null}
        onActiveChange={noop}
        pick={() => null}
        label={label}
        className={`${styles.frame} ${className ?? ""}`}
      >
        <ChartState
          kind={state}
          shape="line"
          message={state === "error" ? (error === true ? undefined : error) : empty}
        />
      </ChartFrame>
    );

  const scene: AreaScene = {
    theme,
    mode,
    insets: sceneInsets,
    tops: sampled?.tops ?? model.tops,
    sampled,
    domain: shownDomain,
    times,
    colours,
    projectedFrom: projectedFrom ?? null,
    active,
    range: rangeLo && rangeHi ? { lo: rangeLo, hi: rangeHi } : null,
    replay,
    valuesKey,
  };

  /* ——— Labels and the tooltip follow the surface every frame ——— */
  const labelValues = percent ? model.tops[0] : layers > 1 ? model.totals : model.raw[0];
  const showTooltip = tooltip !== false;
  // Only the labels that can show are mounted (and solved each frame).
  const pool = labelPool(
    areaLabelPlan(windowed ? labelValues.slice(lo, hi + 1) : labelValues, {
      mode: labels,
      active: active === null ? null : active - (windowed ? lo : 0),
      tooltip: showTooltip,
    }),
    windowed ? lo : 0,
  );
  const onFrame = (f: AreaFrame) => {
    notifyFrame?.(f);
    const obstacles: Rect[] = [];
    // In a zoomed view only what lies inside the real plot is marked or labelled.
    const realLeft = insets.left,
      realRight = f.width - insets.right;
    const inside = (x: number) => !zoomedNow || (x >= realLeft - 1 && x <= realRight + 1);
    // The focus marker rides the surface with the gliding focus, so it, the flare and the beam
    // move as one; the newest point of a line carries the quieter `latest` marker.
    moveMarker(
      marker.current,
      f.focus && f.focus.amount > 0.3 && inside(f.focus.x) ? f.focus : null,
    );
    const latestShown =
      f.line &&
      f.latest &&
      inside(f.latest.x) &&
      !(f.focus && Math.abs(f.focus.x - f.latest.x) < 14)
        ? f.latest
        : null;
    moveMarker(newest.current, latestShown);
    const card = tip.current;
    const anchorY = active !== null ? f.points[top]?.[active] : NaN;
    if (card && active !== null && Number.isFinite(anchorY)) {
      const at = liquidTooltipPosition(
        { x: f.xs[active], y: anchorY },
        { width: card.offsetWidth, height: card.offsetHeight },
        { left: 4, top: 4, right: f.width - 4, bottom: f.plot.bottom - 4 },
        f.top,
      );
      place(card, at.left, at.top);
      card.dataset.side = at.side;
      obstacles.push({
        left: at.left,
        top: at.top,
        right: at.left + card.offsetWidth,
        bottom: at.top + card.offsetHeight,
      });
    } else if (card) card.style.visibility = "hidden";
    // The focus marker, with its lensing ring.
    if (f.focus)
      obstacles.push({
        left: f.focus.x - 12,
        right: f.focus.x + 12,
        top: f.focus.y - 12,
        bottom: f.focus.y + 12,
      });
    // Reference labels sit at the plot's right end, above their line.
    for (const reference of references)
      if ("value" in reference && typeof reference.label === "string") {
        const y = valueToY(reference.value, f.plot, shownDomain);
        const w = textWidth(reference.label, TYPE.micro) + 6;
        obstacles.push({ left: f.plot.right - w, top: y - 19, right: f.plot.right, bottom: y });
      }
    // A window labels its own best, worst and latest (the whole series without one).
    const planned = areaLabelPlan(windowed ? labelValues.slice(lo, hi + 1) : labelValues, {
      mode: labels,
      active: active === null ? null : active - (windowed ? lo : 0),
      tooltip: showTooltip,
      reached: f.reached,
      xs: windowed ? f.xs.slice(lo, hi + 1) : f.xs,
    });
    const priorities = windowed
      ? labelValues.map((_, i) => (i >= lo && i <= hi && inside(f.xs[i]) ? planned[i - lo] : 0))
      : planned;
    const requests: ValueLabelRequest[] = pool.map((i) => {
      const y = percent ? f.points[0]?.[i] : f.points[top]?.[i];
      if (!Number.isFinite(y)) return { id: `v${i}`, x: 0, y: 0, side: "above", priority: 0 };
      // A label never sits inside a fill: above the surface for a value over the baseline,
      // clearing the surface across its whole width (not just at its point, so a label slid
      // inside the frame never sits on a slope); under the trough for one below it. Where there's
      // no room outside, the label hides rather than drop into the fill.
      let anchor = y;
      let side: "above" | "below" = percent ? "below" : "above";
      if (!percent && priorities[i] > 0) {
        const w =
          figureWidth(formatValue(labelValues[i], valueFormat), TYPE.figure) *
            (active === i ? LIFT : 1) +
          4;
        const left = Math.max(insets.left - 4, Math.min(f.width - w, f.xs[i] - w / 2));
        if (labelValues[i] < 0) {
          side = "below";
          anchor = Math.max(y, surfaceFloor(f.top.samples, f.top.from, f.top.step, left, left + w));
        } else
          anchor = Math.min(
            y,
            surfaceCeiling(f.top.samples, f.top.from, f.top.step, left, left + w),
          );
      }
      return {
        id: `v${i}`,
        x: f.xs[i],
        y: anchor,
        side,
        flip: false,
        offset: side === "below" ? 8 : 11,
        priority: priorities[i],
        lifted: active === i,
      };
    });
    valueLabels.place(requests, {
      // Clear of the value ticks on the left, and above the x axis.
      bounds: { left: insets.left - 4, top: 0, right: f.width, bottom: f.plot.bottom - 2 },
      obstacles,
    });
  };

  /* ——— Reading aloud and the data table ——— */
  const formatted = (value: number) => formatValue(value, format);
  const describeRow = (i: number) => {
    const parts = keys.map(
      (key, k) =>
        `${plain(seriesName(key), key)} ${formatted(model.raw[k][i])}${
          percent && Number.isFinite(model.totals[i])
            ? ` (${formatValue(model.tops[k][i] - model.bottoms[k][i], { kind: "percent" })})`
            : ""
        }`,
    );
    if (layers > 1 && !line) parts.unshift(`total ${formatted(model.totals[i])}`);
    if (rangeLo && rangeHi && Number.isFinite(rangeLo[i]) && Number.isFinite(rangeHi[i]))
      parts.push(
        `${(range?.label ?? "range").toLowerCase()} ${formatted(rangeLo[i])} to ${formatted(rangeHi[i])}`,
      );
    return `${title(i)}${projected(i) ? " (projected)" : ""}: ${parts.join(", ")}.`;
  };
  const columns = [
    plain(config[xKey]?.label, xKey.charAt(0).toUpperCase() + xKey.slice(1)),
    ...keys.map((key) => plain(seriesName(key), key)),
    ...(range ? [`${range.label ?? "Range"} (low)`, `${range.label ?? "Range"} (high)`] : []),
  ];
  const tableRows = data.map((_, i) => [
    title(i) + (projected(i) ? " (projected)" : ""),
    ...keys.map((_, k) => formatted(model.raw[k][i])),
    ...(rangeLo && rangeHi ? [formatted(rangeLo[i]), formatted(rangeHi[i])] : []),
  ]);

  const axisValues = brush
    ? ticks.filter((t) => t >= shownDomain[0] && t <= shownDomain[1])
    : ticks;
  const giveWay =
    valueAxis === "full"
      ? null
      : firstLabelGiveWay(formatTick, {
          values: percent ? [] : windowed ? labelValues.slice(lo, hi + 1) : labelValues,
          mode: labels,
          domain: shownDomain,
          plotHeight: frameHeight - insets.top - insets.bottom,
        });
  const chart = (
    <ChartFrame
      credit={<LiquidCredit />}
      theme={theme}
      height={frameHeight}
      insets={insets}
      count={count}
      active={active}
      onActiveChange={setActive}
      pick={(x, _y, size) => {
        const p = plotRect(size, insets);
        if (x < p.left - 18 || x > p.right + 18) return null;
        if (!zoomedNow) {
          const i = nearestIndex(xPositions(count, p.left, p.right, times), x);
          return i === null || !windowed ? i : Math.max(lo, Math.min(hi, i));
        }
        const v = plotRect(size, sceneInsets);
        const i = nearestIndex(xPositions(count, v.left, v.right, times), x);
        return i === null ? null : Math.max(lo, Math.min(hi, i));
      }}
      keys={windowed ? (key, at) => stepInWindow(key, at, lo, hi) : undefined}
      label={label}
      describe={describe ?? describeRow}
      table={{ caption: label, columns, rows: tableRows }}
      plotRef={plotRef}
      className={`${styles.frame} ${className ?? ""}`}
    >
      {axes && (
        <ValueAxis
          // The full axis is the library's default and keeps every tick; on a quiet one, a tick
          // beside the first value's label gives way, its line with it, so the label never sits on a
          // line it doesn't name.
          ticks={axisValues.filter((t) => giveWay === null || t === 0 || giveWay(t) !== "")}
          // A ruler's graduations keep their spacing across the tick that gave way.
          graduations={axisValues}
          format={giveWay ?? formatTick}
          domain={shownDomain}
          insets={insets}
          mode={valueAxis}
        />
      )}
      {axes && <Bands references={references} domain={shownDomain} insets={insets} />}
      <LiquidLayer
        clip={zoomedNow ? { left: insets.left, right: insets.right } : null}
        scene={scene}
        onFrame={onFrame}
        onPaint={onPaint}
        plotRef={plotRef}
        colours={colours}
        theme={theme}
        mode={mode}
        rangeColour={range ? swatch(0) : null}
      />
      {axes && (
        <Marks
          references={references}
          events={brush ? [] : events}
          domain={shownDomain}
          insets={insets}
          count={count}
          times={times}
        />
      )}
      {axes && brush && (
        <Marks
          references={[]}
          events={events.filter((e) => e.index >= lo && e.index <= hi)}
          domain={shownDomain}
          insets={sceneInsets}
          count={count}
          times={times}
        />
      )}
      {axes && !brush && (
        <XAxis
          count={count}
          times={times}
          names={data.map((_, i) => shortName(i))}
          insets={insets}
          tint={(t) => rgbCss(gradientAt(colours[top] ?? [], t))}
        />
      )}
      {axes && brush && (
        <ViewAxis
          view={view}
          xOf={xOf}
          byTime={byTime}
          count={count}
          names={data.map((_, i) => shortName(i))}
          insets={insets}
          tint={(t) => rgbCss(gradientAt(colours[top] ?? [], t))}
          extent={[x0, x1]}
        />
      )}
      <FocusMarker ref={marker} colour={swatch(top)} visible={false} />
      {line && <FocusMarker ref={newest} colour={swatch(top)} variant="latest" visible={false} />}
      {pool.map((i) => {
        const figure = (className: string) => (
          <Figure
            value={labelValues[i]}
            kind={valueFormat.kind}
            decimals={percent ? 0 : valueFormat.decimals}
            signed={valueFormat.signed}
            unit={percent ? undefined : valueFormat.unit}
            currency={valueFormat.currency}
            className={className}
          />
        );
        return (
          <ValueLabel key={`v${i}`} ref={valueLabels.ref(`v${i}`)} active={active === i}>
            {callout?.index === i && !percent ? (
              <KeyValue figure={figure(roles.figureL)} note={callout.note} />
            ) : (
              figure(`${roles.figureS} ${roles.lift} ${percent ? styles.inside : ""}`)
            )}
          </ValueLabel>
        );
      })}
      {showTooltip && active !== null && active < count && (
        <AreaTooltipCard
          ref={tip}
          index={active}
          model={model}
          keys={keys}
          line={line}
          percent={percent}
          format={format}
          title={title}
          shortName={shortName}
          seriesName={seriesName}
          swatch={swatch}
          tint={(i) => {
            const t = count > 1 ? i / (count - 1) : 0;
            const at = times && span ? (times[i] - times[0]) / span : t;
            return rgbCss(gradientAt(colours[top] ?? [], at));
          }}
          range={
            rangeLo && rangeHi ? { lo: rangeLo, hi: rangeHi, label: range?.label ?? "Range" } : null
          }
          projected={projected(active)}
        />
      )}
    </ChartFrame>
  );
  if (!brush) return chart;

  // The overview: the same area, thin and bare, graphite outside the window and lit inside it.
  const stripHeight = brush.height ?? 60;
  // The bounds read to the point: a day for daily data, an hour for hourly.
  const pitch = byTime && count > 1 ? Math.abs(x1 - x0) / (count - 1) : 0;
  const boundShort = byTime ? timeTickFormat(Math.max(pitch * 30, pitch)) : null;
  const boundLong = byTime
    ? (ms: number) =>
        new Intl.DateTimeFormat("en-US", {
          month: "long",
          day: "numeric",
          year: "numeric",
          ...(pitch < 86_400_000 ? { hour: "2-digit", minute: "2-digit", hour12: false } : {}),
          timeZone: "UTC",
        }).format(new Date(ms))
    : null;
  const boundName = (i: number) =>
    xLabel?.(data[i], i) ?? (boundShort && times ? boundShort(times[i]) : shortName(i));
  const boundTitle = (i: number) =>
    xTitle?.(data[i], i) ?? (boundLong && times ? boundLong(times[i]) : title(i));
  const quiet = Object.fromEntries(
    keys.map((key) => [key, { label: config[key]?.label, colors: OVERVIEW_GRAPHITE }]),
  ) as ChartConfig;
  return (
    <div ref={root} className={`${styles.brushed} ${className ?? ""}`}>
      {chart}
      {count > 1 && (
        <BrushStrip
          theme={theme}
          height={stripHeight}
          insets={{ left: insets.left, right: insets.right }}
          extent={[x0, x1]}
          range={windowRange ? [xOf(windowRange[0]), xOf(windowRange[1])] : null}
          onRangeChange={(next) =>
            setRange(next ? [indexOfX(next[0], xOf, count), indexOfX(next[1], xOf, count)] : null)
          }
          snap={byTime ? times! : "integer"}
          minSpan={byTime ? Math.abs(xOf(minPoints - 1) - xOf(0)) : minPoints - 1}
          colour={swatch(top)}
          format={(v) => <span>{boundName(indexOfX(v, xOf, count))}</span>}
          describe={(r) => {
            if (!r) return `All ${count} points, ${boundTitle(0)} to ${boundTitle(count - 1)}`;
            const a = indexOfX(r[0], xOf, count),
              b = indexOfX(r[1], xOf, count);
            return `${boundTitle(a)} to ${boundTitle(b)}, ${b - a + 1} of ${count} points`;
          }}
          label={brush.label ?? "Choose the range shown"}
        >
          {(tone) => (
            <AreaChart
              data={data}
              config={tone === "quiet" ? quiet : config}
              xKey={xKey}
              xType={byTime ? "time" : "category"}
              series={keys}
              stack={stack}
              measure={measure}
              format={format}
              domain={domain}
              material={material}
              density="tile"
              height={stripHeight}
              labels="none"
              tooltip={false}
              axes={false}
              insets={{ left: insets.left, right: insets.right, top: 8, bottom: 6 }}
              theme={theme}
              replay={replay}
              label={`${label} (overview)`}
            />
          )}
        </BrushStrip>
      )}
    </div>
  );
}

/** Graphite for the overview outside the window: the core's out-of-focus tone. */
const grey = (theme: Theme) => `rgb(${GRAPHITE[theme].map((c) => Math.round(c * 255)).join(" ")})`;
const OVERVIEW_GRAPHITE = { dark: [grey("dark")], light: [grey("light")] };

/** The data index nearest an x (time or index). */
function indexOfX(x: number, xOf: (i: number) => number, count: number) {
  let best = 0;
  for (let i = 1; i < count; i++) if (Math.abs(xOf(i) - x) < Math.abs(xOf(best) - x)) best = i;
  return best;
}

/** Arrow keys, Home and End inside a brushed window: they step through the points it shows and
 * wrap at its ends. Other keys fall through to the frame. */
function stepInWindow(key: string, active: number | null, lo: number, hi: number) {
  const at = active !== null && active >= lo && active <= hi ? active : null;
  if (key === "ArrowRight") return at === null || at >= hi ? lo : at + 1;
  if (key === "ArrowLeft") return at === null || at <= lo ? hi : at - 1;
  if (key === "Home") return lo;
  if (key === "End") return hi;
  return undefined;
}

/** The x axis of a brushed view: calendar ticks (month starts, Monday weeks) over the view for
 * times, or the names of the points in view, thinned to fit; the focused point's name in a pill. */
function ViewAxis({
  view,
  xOf,
  byTime,
  count,
  names,
  insets,
  tint,
  extent,
}: {
  view: readonly [number, number];
  xOf: (i: number) => number;
  byTime: boolean;
  count: number;
  names: readonly string[];
  insets: Insets;
  tint: (t: number) => string;
  extent: readonly [number, number];
}) {
  const { size, active } = useChartFrame();
  if (!size.width || !count || !(view[1] > view[0])) return null;
  const plot = plotRect(size, insets);
  const width = plot.right - plot.left;
  const px = (x: number) => plot.left + ((x - view[0]) / (view[1] - view[0])) * width;
  const along = (x: number) =>
    extent[1] > extent[0] ? (x - extent[0]) / (extent[1] - extent[0]) : 0;
  const fit = (x: number, text: string) => {
    const half = textWidth(text, TYPE.label) / 2 + 2;
    return Math.max(half, Math.min(size.width - half, x));
  };
  const activeX = active !== null && active < count ? px(xOf(active)) : null;
  const room = active !== null ? textWidth(names[active] ?? "", TYPE.label) / 2 + 30 : 0;
  const items: { key: string; x: number; text: string; active: boolean; t: number }[] = [];
  if (byTime) {
    const wanted = Math.max(2, Math.floor(width / 96));
    for (const tick of calendarTicks(view, wanted, { locale: "en-US" })) {
      const x = px(tick.value);
      if (x < plot.left - 1 || x > plot.right + 1) continue;
      if (activeX !== null && Math.abs(x - activeX) < room + textWidth(tick.label, TYPE.label) / 2)
        continue;
      items.push({
        key: `t${tick.value}`,
        x,
        text: tick.label,
        active: false,
        t: along(tick.value),
      });
    }
  } else {
    const first = Math.max(0, Math.ceil(view[0] - 1e-6)),
      last = Math.min(count - 1, Math.floor(view[1] + 1e-6));
    const shown = Array.from({ length: Math.max(0, last - first + 1) }, (_, k) => first + k);
    const widest = shown.reduce((w, i) => Math.max(w, textWidth(names[i] ?? "", TYPE.label)), 0);
    const visible = xLabelVisibility(
      shown.map((i) => px(i)),
      widest,
      active !== null && active >= first && active <= last ? active - first : null,
    );
    shown.forEach((i, k) => {
      if (visible[k] && i !== active)
        items.push({ key: `c${i}`, x: px(i), text: names[i], active: false, t: along(i) });
    });
  }
  if (activeX !== null && active !== null)
    items.push({
      key: "active",
      x: activeX,
      text: names[active],
      active: true,
      t: along(xOf(active)),
    });
  return (
    <div className={styles.xAxis} aria-hidden="true">
      {items.map((item) => (
        <span
          key={item.key}
          className={`${styles.x} ${roles.label}`}
          data-active={item.active}
          style={
            {
              left: fit(item.x, item.text),
              "--tint": item.active ? tint(item.t) : undefined,
            } as CSSProperties
          }
        >
          {item.text}
        </span>
      ))}
    </div>
  );
}

/* ——— The liquid layer: canvas and crisp SVG parts ——— */

function LiquidLayer({
  scene,
  onFrame,
  onPaint,
  plotRef,
  colours,
  theme,
  mode,
  rangeColour,
  clip = null,
}: {
  /** Cut the layer at the real plot's left and right (insets, px): a zoomed view. */
  clip?: { left: number; right: number } | null;
  scene: AreaScene;
  onFrame: (frame: AreaFrame) => void;
  onPaint?: (painted: boolean) => void;
  plotRef: RefObject<HTMLDivElement | null>;
  colours: readonly (readonly Rgb[])[];
  theme: Theme;
  mode: AreaMode;
  rangeColour: string | null;
}) {
  const id = useId().replace(/:/g, "");
  const { box, canvas, lineCanvas, svg, pointer, release } = useLiquidArea({
    scene,
    onFrame,
    onPaint,
  });

  // The frame owns focus; the engine also wants the raw pointer, for the ripple and the spot.
  useEffect(() => {
    const plot = plotRef.current;
    if (!plot) return;
    const move = (event: PointerEvent) => {
      const r = plot.getBoundingClientRect();
      pointer(event.clientX - r.left, event.clientY - r.top, event.timeStamp, event.pointerType);
    };
    const leave = () => release();
    plot.addEventListener("pointermove", move);
    plot.addEventListener("pointerdown", move);
    plot.addEventListener("pointerleave", leave);
    return () => {
      plot.removeEventListener("pointermove", move);
      plot.removeEventListener("pointerdown", move);
      plot.removeEventListener("pointerleave", leave);
    };
  }, [plotRef, pointer, release]);

  const layers = colours.length;
  const top = layers - 1;
  const light = theme === "light";
  const line = mode === "line";
  /** The edge: luminous on dark (the liquid's colour lifted towards white), the pigment on light. */
  const edgeColour = (stops: readonly Rgb[], t: number) => {
    const c = gradientAt(stops, t);
    if (line) return light ? c : mix(c, WHITE, 0.12);
    return light ? c : mix(c, WHITE, 0.62);
  };
  const STOPS = [0, 0.25, 0.5, 0.75, 1];
  /** The surface flare's profile along the edge: a short, soft stretch. */
  const SPOT = [
    [0, 0],
    [0.2, 0.08],
    [0.35, 0.45],
    [0.5, 1],
    [0.65, 0.45],
    [0.8, 0.08],
    [1, 0],
  ] as const;
  return (
    <div
      ref={box}
      className={styles.layer}
      style={clip ? { clipPath: `inset(-40px ${clip.right}px -40px ${clip.left}px)` } : undefined}
    >
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
      <canvas ref={lineCanvas} className={styles.lines} aria-hidden="true" />
      <svg ref={svg} className={styles.svg} data-mode={mode} aria-hidden="true">
        <defs>
          {colours.map((stops, k) => (
            <Fragment key={k}>
              <linearGradient
                id={`${id}-edge-${k}`}
                data-gradient=""
                gradientUnits="userSpaceOnUse"
                x1="0"
                x2="1"
                y1="0"
                y2="0"
              >
                {STOPS.map((t, i) => (
                  <stop
                    key={t}
                    offset={t}
                    stopColor={rgbCss(edgeColour(stops, t))}
                    stopOpacity={i === 0 && !line ? 0.6 : 1}
                  />
                ))}
              </linearGradient>
              <linearGradient
                id={`${id}-fill-${k}`}
                data-gradient=""
                gradientUnits="userSpaceOnUse"
                x1="0"
                x2="1"
                y1="0"
                y2="0"
              >
                {STOPS.map((t) => (
                  <stop key={t} offset={t} stopColor={rgbCss(gradientAt(stops, t))} />
                ))}
              </linearGradient>
            </Fragment>
          ))}
          <linearGradient id={`${id}-depth`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor="#fff" />
            <stop offset="1" stopColor={layers > 1 ? "#666" : "#141414"} />
          </linearGradient>
          <mask id={`${id}-mask`} maskUnits="userSpaceOnUse">
            <rect data-role="depth-rect" fill={`url(#${id}-depth)`} />
          </mask>
          <clipPath id={`${id}-actual`}>
            <rect data-role="clip-actual" />
          </clipPath>
          <clipPath id={`${id}-projected`}>
            <rect data-role="clip-projected" />
          </clipPath>
          <pattern
            id={`${id}-etch`}
            width="6"
            height="6"
            patternUnits="userSpaceOnUse"
            patternTransform="rotate(45)"
          >
            <line x1="0" y1="0" x2="0" y2="6" className={styles.etchLine} />
          </pattern>
          <linearGradient
            id={`${id}-spot`}
            data-role="spot-gradient"
            gradientUnits="userSpaceOnUse"
            x1="0"
            x2="44"
            y1="0"
            y2="0"
          >
            {SPOT.map(([offset, opacity]) => (
              <stop key={offset} offset={offset} stopColor="#fff" stopOpacity={opacity} />
            ))}
          </linearGradient>
          <linearGradient
            id={`${id}-beam`}
            data-role="beam-gradient"
            gradientUnits="userSpaceOnUse"
            x1="0"
            x2="0"
            y1="0"
            y2="1"
          >
            <stop offset="0" stopOpacity="0" />
            <stop offset=".5" stopOpacity={light ? 0.24 : 0.5} />
            <stop offset="1" stopOpacity="0" />
          </linearGradient>
        </defs>
        {/* Flat bodies: drawn only without WebGL or when forced flat. */}
        <g mask={`url(#${id}-mask)`} className={styles.bodies}>
          {colours.map((_, k) => (
            <path key={k} data-role="body" data-layer={k} fill={`url(#${id}-fill-${k})`} />
          ))}
          <g clipPath={`url(#${id}-projected)`}>
            {colours.map((_, k) => (
              <path key={k} data-role="body-etch" data-layer={k} fill={`url(#${id}-etch)`} />
            ))}
          </g>
        </g>
        {rangeColour && (
          <>
            <path data-role="range" className={styles.range} style={{ fill: rangeColour }} />
            <path
              data-role="range-edge"
              className={styles.rangeEdge}
              style={{ stroke: rangeColour }}
            />
          </>
        )}
        {/* A faint beam of light through the focused point, fading within a third of the plot. */}
        <g data-role="beam" className={styles.beam} opacity="0">
          <rect data-width="1" fill={`url(#${id}-beam)`} />
          {!light && <rect data-width="6" fill={`url(#${id}-beam)`} opacity="0.18" />}
        </g>
        {colours.map((_, k) => (
          <Fragment key={k}>
            <g clipPath={`url(#${id}-actual)`}>
              <path
                data-role="edge"
                data-layer={k}
                className={styles.edge}
                data-top={k === top}
                stroke={`url(#${id}-edge-${k})`}
              />
            </g>
            <g clipPath={`url(#${id}-projected)`}>
              <path
                data-role="edge"
                data-layer={k}
                className={`${styles.edge} ${styles.projectedEdge}`}
                data-top={k === top}
                stroke={`url(#${id}-edge-${k})`}
              />
            </g>
          </Fragment>
        ))}
        <path data-role="core" className={styles.core} clipPath={`url(#${id}-actual)`} />
        <path data-role="spot" className={styles.spot} stroke={`url(#${id}-spot)`} opacity="0" />
        <path data-role="glint" className={styles.glint} pathLength={1} />
        <line
          data-role="seam"
          className={styles.seam}
          stroke={`url(#${id}-edge-${top})`}
          opacity="0"
        />
      </svg>
    </div>
  );
}
