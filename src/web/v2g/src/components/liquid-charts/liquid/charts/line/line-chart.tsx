"use client";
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

import {
  ChartFrame,
  ChartScope,
  ChartState,
  cssToRgb,
  EventMarker,
  Figure,
  FocusMarker,
  axisTicks,
  Gridlines,
  NameText,
  Legend,
  MarkSurface,
  niceStep,
  noop,
  placeLabels,
  placeTooltip,
  ReferenceBand,
  ReferenceLine,
  seriesColour,
  useActive,
  useChartFrame,
  useValueLabels,
  ValueLabel,
  KeyValue,
  type ChartConfig,
  type Insets,
  type LabelMode,
  type Rgb,
  type Theme,
  type ValueAxis,
} from "@/components/liquid-charts/liquid/core";
import {
  crosshairOrder,
  DENSITY,
  dodge,
  endLabelMode,
  figureWidth,
  formatValue,
  lastDefined,
  lineDomain,
  lineGeometry,
  lineInsets,
  lineTicks,
  labelAir,
  latestActual,
  nearestSeries,
  pointIds,
  seriesValues,
  textWidth,
  tickFormatter,
  TYPE,
  valueLabelPlan,
  viewIndices,
  eventLabelVisibility,
  type LineCurve,
  type LineDensity,
  type LineFormat,
  type LineGeometry,
  type LineRow,
  type Value,
} from "./layout";
import {
  lineFocusState,
  lineStrokeWidth,
  lineFrameFocus,
  lineMarkerPlan,
  lineAnnotationObstacles,
  lineValueLabelIndices,
  lineValueLabelPlacement,
  lineTooltipPlacement,
} from "./frame-policy";
import {
  DragReadout,
  guessBand,
  GuessControls,
  guessSpan,
  GuessZone,
  useGuess,
  type GuessResult,
  type GuessSpan,
} from "@/components/liquid-charts/liquid/drag";
import {
  useCallback,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { useLineMarks, type LineFrame, type LineScene, type LineTarget } from "./line-marks";
import { LineTooltipCard, plainLineText as plain } from "./tooltip-card";
import { BrushStrip, useSpringValues } from "@/components/liquid-charts/liquid/zoom";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { placeMarker, seriesInk } from "./series-stroke";
import { lineTimeLabelPlan } from "./axis-policy";
import "./line-chart.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-line-chart-");

type Tone = "neutral" | "good" | "bad" | "accent";

/** A quiet line at a value: a target, an SLO, an average, a previous close. */
export type LineReference = { value: number; label?: ReactNode; tone?: Tone; dashed?: boolean };
/** A quiet band between two values: a normal range, a comfort zone. */
export type LineRange = { from: number; to: number; label?: ReactNode; tone?: Tone };
/** A moment: a deploy, a launch, an earnings call. */
export type LineEvent = { index: number; label: string; tone?: Tone };
/** A translucent band between two fields: a confidence interval or a forecast's likely range. */
export type LineBand<Row extends LineRow> = {
  lower: keyof Row & string;
  upper: keyof Row & string;
  /** The series it belongs to (its colour and focus). Default: the first series. */
  series?: keyof Row & string;
  /** Its name in the tooltip ("80% range"). */
  label?: string;
};
export type LineTooltip = "single" | "crosshair";
/** A brush on an overview of the whole series, choosing the window the chart shows. */
export type LineBrush = {
  /** The window shown, controlled: its first and last data index; null for everything. */
  range?: readonly [number, number] | null;
  /** The starting window when uncontrolled. Default everything. */
  defaultRange?: readonly [number, number] | null;
  /** Every change, live while dragging; null when cleared. */
  onRangeChange?: (range: [number, number] | null) => void;
  /** The fewest points the window holds. Default 5 (or every point, when there are fewer). */
  minPoints?: number;
  /** The overview strip's height, px. */
  height?: number;
  /** The overview's accessible name. Default "Choose the range shown". */
  label?: string;
};

/** Draw your guess: a stretch of one series is hidden, the reader draws it (pointer, touch or the
 * keyboard), then "Show me" reveals the real line, the gap between the two shaded quietly, and a
 * sentence says how close it came. */
export type LineGuess = {
  /** The first hidden point (a data index, at least 1: the point before it anchors the guess). */
  from: number;
  /** The last hidden point. Default the last point. */
  to?: number;
  /** The series hidden. Default the first. */
  series?: string;
  /** Revealed, controlled. */
  revealed?: boolean;
  onRevealedChange?: (revealed: boolean) => void;
  /** Every change to the guess, by data index (null where nothing is drawn). */
  onChange?: (guess: readonly (number | null)[]) => void;
  /** When "Show me" is pressed, with how close the guess came. */
  onReveal?: (result: GuessResult | null) => void;
  /** The keyboard's step, in value units. Default a round fortieth of the value axis. */
  step?: number;
  /** The sentence after the reveal. Default: how close it came, and where it ended. */
  verdict?: (result: GuessResult) => ReactNode;
};

export type LineChartProps<Row extends LineRow> = {
  data: readonly Row[];
  /** Series colours and names. Colours come only from here. */
  config: ChartConfig;
  /** The field that names each point (the x axis): a date, a time, a step. */
  xKey: keyof Row & string;
  /** Fields to draw. Default: every config key except `xKey`, `compare` and band edges. */
  series?: readonly (keyof Row & string)[];
  /** A longer name for the tooltip and screen readers ("Tuesday 14 October" for "14"). */
  xTitle?: (row: Row, index: number) => string;
  /** A field drawn as a quiet dashed line under the lead series: the previous period. Its colour
   * comes from its config entry, or the lead series' when it has none. */
  compare?: keyof Row & string;
  /** Values from this index on are a forecast: dashed, and "Forecast" in the tooltip. */
  forecastFrom?: number;
  /** A name for the moment the forecast begins, set as an event ("Today"). */
  forecastLabel?: string;
  bands?: readonly LineBand<Row>[];
  references?: readonly LineReference[];
  ranges?: readonly LineRange[];
  events?: readonly LineEvent[];
  curve?: LineCurve;
  /** The latest readings: each lit line's last stretch burns a little brighter and a small marker
   * breathes there (on the line in focus only, when there are more than three). Default true. */
  tip?: boolean;
  /** Name each line at its right end instead of a legend. `auto` labels two or more lines when
   * the names fit, and falls back to a legend when they don't. */
  endLabels?: boolean | "auto";
  /** A legend with series toggles. `auto` shows it when end labels are off or don't fit. */
  legend?: boolean | "auto";
  /** A series lit at rest; the rest go graphite (out of focus). */
  highlight?: keyof Row & string;
  /** Scrub: lines are lit up to the point in focus and quieter after it. Default true. */
  scrub?: boolean;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: LineDensity;
  /** The point in focus (a data index), controlled. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** The series in focus, controlled; others go graphite. */
  focusedSeries?: string | null;
  onFocusedSeriesChange?: (key: string | null) => void;
  /** Value labels on the lead line: auto (best, worst, latest), all, ends or none. Default auto for
   * one line, none for several (end labels name them). */
  labels?: LabelMode;
  /** The value that matters, set larger in the first ink with a short note under it ("Highest
   * month"), when the label mode shows its label (`ends` for a latest, say). */
  callout?: { index: number; note?: ReactNode };
  /** `true` picks crosshair for several lines and single for one. */
  tooltip?: boolean | LineTooltip;
  format?: LineFormat;
  tickFormat?: (value: number) => string;
  /** The value axis: every tick (`full`, the default), quiet hairlines with the unit on the top
   * tick only, or `none` when the line's values are labelled. */
  valueAxis?: ValueAxis;
  domain?: readonly [number, number];
  /** Keep zero on the value axis. Lines don't need it; default false. */
  includeZero?: boolean;
  insets?: Partial<Insets>;
  /** Lines as light (the default, style rule 3) or plain flat strokes. */
  material?: "light" | "flat";
  /** An overview strip under the chart with a brush that chooses the window shown: drag across
   * it, drag its handles or window, or use the keyboard. The chart's x and y domains spring to
   * each new window. `true` starts with everything; pass options to control it. */
  brush?: boolean | LineBrush;
  /** Draw your guess over a hidden stretch of one series, then reveal it. */
  guess?: LineGuess;
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  /** Change to replay the draw-in. */
  replay?: number;
  /** The chart's accessible name. */
  label: string;
  /** One sentence for the focused point (a data index), read aloud. */
  describe?: (index: number) => string;
  /** Every line as drawn each frame, in the plot box's px (its springing points and tone), with
   * the box's size: for something laid over the chart that follows its lines. */
  onFrame?: (frame: LineFrame, width: number, height: number) => void;
  className?: string;
};

const FALLBACK: Rgb = [0.57, 0.57, 0.57];
const COMPARE = "compare:";
const GUESS = "guess:";
const HIDDEN = "Hidden";

/**
 * Lines for rates, prices, levels and trends: one or many series on a time axis, drawn as flat
 * strokes (a rate is never filled to zero). A previous period runs quietly dashed underneath; a
 * forecast continues dashed with its likely range as a translucent band; references, ranges and
 * events sit quietly with the axes. Pointer and keyboard scrub through the points: the line lights
 * up to the point in focus, the series nearest the pointer takes focus and the rest go graphite,
 * and a crosshair tooltip reads every series there, the focused one first. Lines are named at
 * their right ends when the names fit, draw in along their path, and spring between updates.
 */
export function LineChart<Row extends LineRow>({
  data,
  config,
  xKey,
  series,
  xTitle,
  compare,
  forecastFrom,
  forecastLabel,
  bands = [],
  references = [],
  ranges = [],
  events = [],
  curve = "monotone",
  tip: burnTip = true,
  endLabels = "auto",
  legend = "auto",
  highlight,
  scrub = true,
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  focusedSeries,
  onFocusedSeriesChange,
  labels,
  callout,
  tooltip = true,
  format = { kind: "number" },
  tickFormat,
  valueAxis = "full",
  domain: domainProp,
  includeZero = false,
  insets: insetOverrides,
  material = "light",
  brush: brushProp,
  guess: guessProp,
  loading = false,
  empty,
  error,
  replay = 0,
  label,
  describe,
  onFrame: onLineFrame,
  className,
}: LineChartProps<Row>) {
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const [pointerSeries, setPointerSeries] = useState<string | null>(null);
  const [hidden, setHidden] = useState<ReadonlySet<string>>(() => new Set());
  const [width, setWidth] = useState(0);
  const root = useRef<HTMLDivElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const focusLine = useRef<HTMLSpanElement>(null);
  const leaders = useRef<SVGPathElement>(null);
  const endRefs = useRef(new Map<string, HTMLDivElement>());
  /** Each end label's ref callback: it files the element under its key for the layout pass. */
  const endRef = useCallback(
    (key: string) => (element: HTMLDivElement | null) => {
      if (element) endRefs.current.set(key, element);
      else endRefs.current.delete(key);
    },
    [],
  );
  const valueLabels = useValueLabels();
  const focusMarker = useRef<HTMLSpanElement>(null);
  const latestMarkers = useRef(new Map<string, HTMLSpanElement>());
  const labelEls = useRef(new Map<string, HTMLDivElement>());
  const brush: LineBrush | null = brushProp ? (brushProp === true ? {} : brushProp) : null;
  const [innerRange, setInnerRange] = useState<readonly [number, number] | null>(
    brush?.defaultRange ?? null,
  );

  useLayoutEffect(() => {
    const element = root.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  const tile = density === "tile";
  const frameHeight = height ?? DENSITY[density].height;
  const stroke = DENSITY[density].stroke;

  /* ——— Data ——— */
  const bandEdges = new Set<string>(bands.flatMap((b) => [b.lower, b.upper]));
  const keys: readonly string[] =
    series ??
    Object.keys(config).filter((key) => key !== xKey && key !== compare && !bandEdges.has(key));
  const rawValues = seriesValues(data, keys);
  const visible = keys.filter((key) => !hidden.has(key));
  /* Draw your guess: the hidden series' real values, and the stretch the reader draws. */
  const guessKey = guessProp
    ? guessProp.series && keys.includes(guessProp.series)
      ? guessProp.series
      : keys[0]
    : null;
  const span: GuessSpan | null =
    guessProp && guessKey ? guessSpan(data.length, guessProp.from, guessProp.to) : null;
  const truth = guessKey ? (rawValues[keys.indexOf(guessKey)] ?? []) : [];
  const anchorValue = span ? anchorOf(truth, span[0]) : null;
  const compareValues = compare ? seriesValues(data, [compare])[0] : null;
  const bandValues = bands.map((band) => ({
    band,
    owner: band.series ?? keys[0],
    lower: seriesValues(data, [band.lower])[0],
    upper: seriesValues(data, [band.upper])[0],
  }));
  const names = data.map((row) => String(row[xKey] ?? ""));
  const ids = pointIds(names);
  const title = (index: number) => xTitle?.(data[index], index) ?? names[index];
  const seriesName = (key: string) => config[key]?.label ?? key;
  const colourOf = (key: string) =>
    seriesColour(config, key, theme, seriesColour(config, keys[0], theme));
  const tintOf = (key: string): Rgb => cssToRgb(colourOf(key)) ?? FALLBACK;
  const forecast =
    forecastFrom !== undefined && forecastFrom >= 0 && forecastFrom < data.length
      ? forecastFrom
      : null;
  const isForecast = (index: number) => forecast !== null && index >= forecast;
  const multi = visible.length > 1;

  /* ——— Focus ——— */
  const {
    focusKey,
    resting,
    litOf,
    lead: focusLead,
  } = lineFocusState({
    visible,
    active,
    focusedSeries,
    pointerSeries,
    highlight,
  });
  const lead = focusLead ?? keys[0];
  const setFocus = (key: string | null) => {
    if (focusedSeries === undefined) setPointerSeries(key);
    onFocusedSeriesChange?.(key);
  };

  /* ——— Scale, labels and insets ——— */
  const labelMode: LabelMode = labels ?? (tile || keys.length > 1 ? "none" : "auto");
  // With value labels, keep a label's height of air beyond the highest and lowest points, so their
  // labels sit clear of the line instead of being dropped.
  const vertical = lineInsets({
    ticks: [],
    density,
    labels: labelMode !== "none",
    events: events.length > 0 || (forecast !== null && !!forecastLabel),
    axis: !tile,
  });
  const plotHeight =
    frameHeight -
    (insetOverrides?.top ?? vertical.top) -
    (insetOverrides?.bottom ?? vertical.bottom);

  /* ——— The brushed window: which indices show, and the domain springing to them ——— */
  const count = data.length;
  const minPoints = Math.max(2, Math.min(count, brush?.minPoints ?? 5));
  const rawRange = brush ? (brush.range === undefined ? innerRange : brush.range) : null;
  const range: [number, number] | null =
    rawRange && count > 1
      ? [
          Math.max(0, Math.min(count - 1, Math.round(Math.min(rawRange[0], rawRange[1])))),
          Math.max(0, Math.min(count - 1, Math.round(Math.max(rawRange[0], rawRange[1])))),
        ]
      : null;
  const setRange = (next: [number, number] | null) => {
    if (brush?.range === undefined) setInnerRange(next);
    brush?.onRangeChange?.(next);
  };
  const windowed = !!range && (range[0] > 0 || range[1] < count - 1);
  // Values outside the window drop out of the domain and the label plan.
  const inWindow = (values: readonly Value[]) =>
    windowed ? values.map((v, i) => (i >= range![0] && i <= range![1] ? v : null)) : values;
  const guessRoom = span ? guessHeadroom(truth) : [];
  const domain = lineDomain(
    [
      ...visible.map((key) => inWindow(rawValues[keys.indexOf(key)] ?? [])),
      ...(compareValues ? [inWindow(compareValues)] : []),
      ...bandValues
        .filter((b) => visible.includes(b.owner))
        .flatMap((b) => [inWindow(b.lower), inWindow(b.upper)]),
    ],
    {
      includeZero,
      domain: domainProp,
      count: DENSITY[density].ticks,
      extra: [
        ...references.map((r) => r.value),
        ...ranges.flatMap((r) => [r.from, r.to]),
        ...guessRoom,
      ],
      air: labelAir(labelMode === "none" ? 0 : 38, plotHeight),
    },
  );

  /* ——— Draw your guess: the guess, its gesture and the reveal ——— */
  const guessing = useGuess({
    count,
    span,
    anchor: anchorValue ?? 0,
    truth,
    min: Math.min(domain[0], domain[1]),
    max: Math.max(domain[0], domain[1]),
    step: guessProp?.step ?? (niceStep(Math.abs(domain[1] - domain[0]) / 40) || 1),
    geometry: () => {
      if (!width) return null;
      const geo = geometryFor(width, frameHeight);
      return {
        x: geo.x,
        index: (px) => (geo.step ? (px - geo.x(0)) / geo.step : 0),
        value: (py) => geo.y.invert(py),
      };
    },
    revealed: guessProp?.revealed,
    onRevealedChange: guessProp?.onRevealedChange,
    onChange: guessProp?.onChange,
    onReveal: guessProp?.onReveal,
  });
  // The hidden stretch shows only as far as the reveal has swept.
  const shownTo = span ? span[0] - 1 + guessing.shown : -1;
  const isHidden = (index: number) =>
    !!span && index >= span[0] && index <= span[1] && index > shownTo;
  const allValues = rawValues.map((values, s) =>
    keys[s] === guessKey && span ? values.map((v, i) => (isHidden(i) ? null : v)) : values,
  );
  const valuesOf = (key: string) => allValues[keys.indexOf(key)] ?? [];
  const guessed = (index: number) => (span ? (guessing.guess[index] ?? null) : null);

  const targetView: [number, number] = range ?? [0, Math.max(0, count - 1)];
  const spring = useSpringValues(
    brush ? [targetView[0], targetView[1], domain[0], domain[1]] : [0, 0, 0, 0],
    {
      rest: [
        1e-3,
        1e-3,
        Math.abs(domain[1] - domain[0]) * 1e-4 || 1e-6,
        Math.abs(domain[1] - domain[0]) * 1e-4 || 1e-6,
      ],
    },
  );
  // With a brush, the x window and the value domain ride one spring; without one, nothing moves.
  const view: [number, number] | null = brush ? [spring.values[0], spring.values[1]] : null;
  const shownDomain: [number, number] = brush ? [spring.values[2], spring.values[3]] : domain;
  const following = !!brush && spring.moving;
  const zoomedNow = !!view && count > 1 && (view[0] > 1e-3 || view[1] < count - 1 - 1e-3);
  const [lo, hi] = viewIndices(count, range);
  const targetTicks = lineTicks(domain, DENSITY[density].ticks);
  const ticks = brush ? lineTicks(shownDomain, DENSITY[density].ticks) : targetTicks;
  const formatTick = axisTicks(
    targetTicks,
    tickFormat ?? tickFormatter(format, targetTicks),
    valueAxis,
  );

  const endKeys = [...visible, ...(compare && compareValues ? [`${COMPARE}${compare}`] : [])];
  const endName = (key: string) =>
    key.startsWith(COMPARE) ? seriesName(key.slice(COMPARE.length)) : seriesName(key);
  // A line's end is its last reading in the window (its last reading, without a brush).
  const endOf = (values: readonly Value[]) =>
    lastDefined(windowed ? values.slice(0, hi + 1) : values);
  const endValueOf = (key: string): Value => {
    const values = key.startsWith(COMPARE) ? (compareValues ?? []) : valuesOf(key);
    const at = endOf(values);
    return at === null || (windowed && at < lo) ? null : values[at];
  };
  const wantEnd = !tile && (endLabels === true || (endLabels === "auto" && visible.length > 1));
  const nameWidth = endKeys.reduce(
    (w, key) => Math.max(w, textWidth(plain(endName(key), key), TYPE.label)),
    0,
  );
  const fullWidth = endKeys.reduce(
    (w, key) =>
      Math.max(
        w,
        textWidth(plain(endName(key), key), TYPE.label) +
          6 +
          figureWidth(formatValue(endValueOf(key), format).replace(/\s/g, ""), TYPE.figure),
      ),
    0,
  );
  const mode = wantEnd
    ? endLabelMode({
        // Before the first measure, assume the labels fit (server and first client render agree).
        width: width || 1e6,
        plotHeight: frameHeight - 44,
        count: endKeys.length,
        full: fullWidth,
        name: nameWidth,
        share: endLabels === true ? 0.42 : 0.3,
      })
    : "none";
  const showLegend =
    !tile && (legend === true || (legend === "auto" && keys.length > 1 && mode === "none"));
  const insets: Insets = {
    ...lineInsets({
      ticks: targetTicks.map(formatTick),
      density,
      endLabels: mode === "full" ? fullWidth : mode === "name" ? nameWidth : 0,
      labels: labelMode !== "none",
      events: events.length > 0 || (forecast !== null && !!forecastLabel),
      axis: !tile,
    }),
    ...insetOverrides,
  };
  const geometryFor = (w: number, h: number) =>
    lineGeometry({ count, width: w, height: h, insets, domain: shownDomain, view });

  const variant: LineTooltip | null =
    tooltip === false || tile
      ? null
      : tooltip === true
        ? visible.length > 1
          ? "crosshair"
          : "single"
        : tooltip;

  /* ——— Value label candidates (the lead line) ——— */
  const leadValues = valuesOf(lead);
  const basePriorities = valueLabelPlan(inWindow(leadValues), {
    mode: labelMode,
    forecastFrom: forecast,
    skipLatest: mode !== "none",
  });
  const candidates = basePriorities.map((p, i) => (p > 0 ? i : -1)).filter((i) => i >= 0);

  /* ——— Marks ——— */
  const scene = (w: number, h: number): LineScene => {
    const g = geometryFor(w, h);
    const at = (values: readonly Value[]) =>
      values.map((v, i) => ({ id: ids[i], x: g.x(i), y: v === null ? null : g.y(v) }));
    const lines: LineTarget[] = [];
    if (compare && compareValues)
      lines.push({
        key: `${COMPARE}${compare}`,
        colour: config[compare]?.colors ? tintOf(compare) : tintOf(lead),
        width: stroke,
        lit: litOf(lead),
        compare: true,
        points: at(compareValues),
      });
    // The reader's guess: dashed light from the known line's last point, under the truth.
    if (span && guessKey && visible.includes(guessKey) && anchorValue !== null) {
      const drawn = data.map((_, i) =>
        i === span[0] - 1 ? anchorValue : i >= span[0] && i <= span[1] ? guessed(i) : null,
      );
      if (drawn.some((v, i) => v !== null && i >= span[0]))
        lines.push({
          key: `${GUESS}${guessKey}`,
          colour: tintOf(guessKey),
          width: stroke,
          lit: guessing.revealed ? 0 : 1,
          guess: true,
          snap: true,
          points: at(drawn),
        });
    }
    // The line in focus draws last, above the rest.
    const order = [...visible].sort((a, b) => litOf(a) - litOf(b));
    for (const key of order) {
      const latest = latestActual(valuesOf(key), forecast);
      lines.push({
        key,
        colour: tintOf(key),
        width: lineStrokeWidth(stroke, key === focusKey),
        focused: key === focusKey,
        lit: litOf(key),
        tip: burnTip && latest !== null ? g.x(latest) : null,
        // A single series casts a short wake of light; several would muddy each other.
        wake: visible.length === 1 && !tile,
        points: at(valuesOf(key)),
      });
    }
    return {
      plot: g.plot,
      curve,
      snap: following,
      // Cut at the plot's sides, with room above and below for the light's bloom.
      clip: zoomedNow
        ? {
            left: g.plot.left - 1,
            right: g.plot.right + 1,
            top: g.plot.top - 12,
            bottom: g.plot.bottom + 12,
          }
        : null,
      lines,
      focusX: scrub && active !== null ? g.x(active) : null,
      focus: active === null ? null : { key: lead, index: active },
      forecastX: forecast === null ? null : g.x(Math.max(0, forecast - 1)),
      bands: [
        ...bandValues
          .filter((b) => visible.includes(b.owner))
          .map((b) => ({
            key: `${b.band.lower}-${b.band.upper}`,
            colour: tintOf(b.owner),
            lit: litOf(b.owner),
            points: b.lower.map((lo, i) => {
              const hi = b.upper[i];
              return {
                id: ids[i],
                x: g.x(i),
                lower: lo === null || hi === null ? null : g.y(lo),
                upper: lo === null || hi === null ? null : g.y(hi),
              };
            }),
          })),
        // After the reveal, the gap between the guess and the truth, shaded quietly.
        ...(span && guessKey && guessing.revealed && visible.includes(guessKey)
          ? [
              (() => {
                const gap = guessBand(guessing.guess, truth, span, shownTo);
                return {
                  key: `${GUESS}gap`,
                  colour: tintOf(guessKey),
                  lit: 0.45,
                  points: gap.lower.map((lo, i) => {
                    const hi = gap.upper[i];
                    return {
                      id: ids[i],
                      x: g.x(i),
                      lower: lo === null || hi === null ? null : g.y(lo),
                      upper: lo === null || hi === null ? null : g.y(hi),
                    };
                  }),
                };
              })(),
            ]
          : []),
      ],
    };
  };

  /** Everything that rides the lines: the focus line (flat only), labels and the tooltip. */
  const onFrame = (frame: LineFrame, w: number, h: number) => {
    onLineFrame?.(frame, w, h);
    const { plot, reveal } = frame;
    const g = geometryFor(w, h);
    const {
      byKey,
      leadPoint,
      x: fx,
      points: focusPoints,
    } = lineFrameFocus({
      frame,
      visible,
      lead,
      active,
      fallbackX: active === null ? null : g.x(active),
      focusPointKey: active !== null && guessKey && isHidden(active) ? `${GUESS}${guessKey}` : lead,
    });
    const toneColour = (key: string, tone: number) => seriesInk(tintOf(key), tone, theme);
    const markers = lineMarkerPlan({
      frame,
      leadPoint,
      lead,
      active,
      series: visible.map((key) => ({
        key,
        latest: latestActual(valuesOf(key), forecast),
        lit: litOf(key),
      })),
      burnTip,
      focusKey,
      resting,
      tile,
      zoomed: zoomedNow,
    });
    placeMarker(focusMarker.current, markers.focus.point, markers.focus.visible);
    for (const marker of markers.latest)
      placeMarker(latestMarkers.current.get(marker.key), marker.point, marker.visible);

    // The focus line.
    const line = focusLine.current;
    if (line) {
      line.style.top = `${plot.top}px`;
      line.style.height = `${Math.max(0, plot.bottom - plot.top)}px`;
      if (fx !== null) line.style.transform = `translateX(${Math.round(fx - 0.5)}px)`;
      // Light marks the focused point itself (a flare and a faint beam); flat lines get a hairline.
      line.style.opacity = fx !== null && !tile && frame.material === "flat" ? "1" : "0";
    }

    const obstacles = lineAnnotationObstacles({
      plot,
      events: events.map((event) => ({ x: g.x(event.index), label: event.label })),
      references: references
        .filter((reference) => reference.label !== undefined)
        .map((reference) => ({
          y: g.y(reference.value),
          label: plain(reference.label, "Reference"),
        })),
    });
    if (candidates.length || active !== null) {
      const placement = lineValueLabelPlacement({
        frame,
        lead,
        values: leadValues,
        priorities: basePriorities,
        active,
        tooltip: !!variant,
        endLabels: mode !== "none",
        width: w,
        zoomed: zoomedNow,
        obstacles,
        measure: (id) => {
          const element = labelEls.current.get(id);
          return { width: element?.offsetWidth ?? 0, height: element?.offsetHeight ?? 0 };
        },
      });
      valueLabels.place(placement.requests, placement.options);
    }

    // End labels: dodged into a stack beside each line's end, then checked by the core solver.
    if (mode !== "none") {
      const items = endKeys.map((key) => {
        const drawn = byKey.get(key);
        const values = key.startsWith(COMPARE) ? (compareValues ?? []) : valuesOf(key);
        const at = endOf(values);
        const point = at === null || (windowed && at < lo) ? undefined : drawn?.points[at];
        const element = endRefs.current.get(key);
        return {
          key,
          point: point && point.y !== null ? { x: point.x, y: point.y } : null,
          element,
          width: element?.offsetWidth ?? 0,
          height: element?.offsetHeight || 18,
          tone: drawn?.tone ?? 1,
        };
      });
      const present = items.filter((item) => item.point);
      const { tops } = dodge(
        present.map((item) => ({ desired: item.point!.y, height: item.height })),
        Math.max(2, plot.top - 10),
        Math.min(h - 2, plot.bottom + 10),
        2,
      );
      const placed = placeLabels(
        present.map((item, k) => ({
          id: item.key,
          x: item.point!.x,
          y: tops[k] + item.height / 2,
          width: item.width,
          height: item.height,
          side: "right" as const,
          offset: 12,
          flip: false,
          priority: item.key === focusKey ? Infinity : 1,
        })),
        { bounds: { left: 0, top: 0, right: w + 2, bottom: h }, gap: 1 },
      );
      let path = "";
      present.forEach((item, k) => {
        const element = item.element;
        const spot = placed[k];
        if (!element || !item.point) return;
        const ready = item.point.x <= reveal + 1;
        element.style.transform = `translate(${spot.left}px, ${spot.top}px)`;
        element.style.visibility = "visible";
        element.style.setProperty(
          "--series",
          toneColour(item.key.startsWith(COMPARE) ? (compare ?? lead) : item.key, 1),
        );
        element.dataset.shown = String(spot.visible && ready);
        element.dataset.dim = String(focusKey !== null && item.key !== focusKey);
        const centre = spot.top + item.height / 2;
        if (spot.visible && ready && Math.abs(centre - item.point.y) > 3)
          path += `M${item.point.x + 6} ${item.point.y}L${spot.left - 3} ${centre}`;
      });
      for (const item of items)
        if (!item.point && item.element) item.element.dataset.shown = "false";
      leaders.current?.setAttribute("d", path);
    }

    // The tooltip, beside the focused points, never over them and never past the end labels.
    if (tip.current && active !== null && variant) {
      const placement = lineTooltipPlacement({
        plot,
        width: w,
        x: fx ?? g.x(active),
        ys: focusPoints.map((p) => p.y),
        endLabels: mode !== "none",
      });
      placeTooltip(tip.current, placement.anchor, placement.bounds);
    }
  };

  /* ——— States ——— */
  const hasData = allValues.some((values) => values.some((v) => v !== null));
  if (error || loading || !data.length || !hasData) {
    const kind = error ? "error" : loading ? "loading" : "empty";
    return (
      <div ref={root} className={`${styles.chart} ${className ?? ""}`}>
        <ChartFrame
          theme={theme}
          height={frameHeight}
          insets={insets}
          count={1}
          active={null}
          onActiveChange={noop}
          pick={() => null}
          label={label}
          className={styles.frame}
        >
          <ChartState
            kind={kind}
            shape="line"
            message={kind === "error" ? (error === true ? undefined : error) : empty}
          />
        </ChartFrame>
      </div>
    );
  }

  /* ——— Reading aloud and the data table ——— */
  const formatted = (value: Value) => formatValue(value, format);
  const describePoint = (index: number) => {
    // A hidden point reads the reader's guess instead, and how to draw it.
    if (guessKey && isHidden(index)) {
      const mine = guessed(index);
      return `${title(index)}: hidden. ${
        mine === null ? "Up and Down draw your guess." : `Your guess ${formatted(mine)}.`
      }`;
    }
    const mine = span && index >= span[0] && index <= span[1] ? guessed(index) : null;
    // The focused line first, then the rest highest first, as the crosshair reads them.
    const order = crosshairOrder(
      visible.map((key) => valuesOf(key)[index]),
      focusKey ? visible.indexOf(focusKey) : null,
    ).map((s) => visible[s]);
    const parts = order.map(
      (key) => `${plain(seriesName(key), key)} ${formatted(valuesOf(key)[index])}`,
    );
    if (compare && compareValues)
      parts.push(`${plain(seriesName(compare), compare)} ${formatted(compareValues[index])}`);
    for (const b of bandValues)
      if (b.lower[index] !== null && b.upper[index] !== null && visible.includes(b.owner))
        parts.push(
          `${b.band.label ?? "range"} ${formatted(b.lower[index])} to ${formatted(b.upper[index])}`,
        );
    if (mine !== null) parts.push(`your guess ${formatted(mine)}`);
    return `${title(index)}${isForecast(index) ? " (forecast)" : ""}: ${parts.join(", ")}.`;
  };
  const columns = [
    plain(config[xKey]?.label, xKey.charAt(0).toUpperCase() + xKey.slice(1)),
    ...keys.map((key) => plain(seriesName(key), key)),
    ...(compare ? [plain(seriesName(compare), compare)] : []),
    ...bands.flatMap((b) => [`${b.label ?? "Range"} low`, `${b.label ?? "Range"} high`]),
    ...(span ? ["Your guess"] : []),
  ];
  const tableRows = data.map((_, i) => [
    title(i) + (isForecast(i) ? " (forecast)" : ""),
    ...keys.map((key) => (key === guessKey && isHidden(i) ? HIDDEN : formatted(valuesOf(key)[i]))),
    ...(compareValues ? [formatted(compareValues[i])] : []),
    ...bandValues.flatMap((b) => [formatted(b.lower[i]), formatted(b.upper[i])]),
    ...(span ? [guessed(i) === null ? "" : formatted(guessed(i))] : []),
  ]);

  /* ——— Keyboard: Up and Down move focus between lines ——— */
  const onKeyDownCapture = (event: KeyboardEvent<HTMLDivElement>) => {
    if (!multi || active === null) return;
    if (guessKey && !guessing.revealed && isHidden(active)) return;
    if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return;
    // Lines in reading order at this point: highest first.
    const order = crosshairOrder(
      visible.map((key) => valuesOf(key)[active]),
      null,
    )
      .filter((s) => valuesOf(visible[s])[active] !== null)
      .map((s) => visible[s]);
    if (!order.length) return;
    event.preventDefault();
    event.stopPropagation();
    const from = focusKey ? order.indexOf(focusKey) : -1;
    const next =
      event.key === "ArrowUp"
        ? order[from <= 0 ? (from < 0 ? 0 : order.length - 1) : from - 1]
        : order[from < 0 || from >= order.length - 1 ? 0 : from + 1];
    setFocus(next);
  };

  const legendItems = [
    ...keys.map((key) => ({ key, label: seriesName(key), color: colourOf(key) })),
    ...(compare
      ? [
          {
            key: `${COMPARE}${compare}`,
            label: seriesName(compare),
            color: config[compare]?.colors ? colourOf(compare) : colourOf(keys[0]),
            muted: true,
          },
        ]
      : []),
  ];

  const fmt = (value: number, className: string = roles.figureS) => (
    <Figure
      value={value}
      kind={format.kind}
      decimals={format.decimals}
      signed={format.signed}
      unit={format.unit}
      currency={format.currency}
      className={className}
    />
  );

  return (
    <div
      ref={root}
      className={`${styles.chart} ${className ?? ""}`}
      onKeyDownCapture={onKeyDownCapture}
    >
      <ChartFrame
        theme={theme}
        height={frameHeight}
        insets={insets}
        count={data.length}
        active={active}
        onActiveChange={(index) => {
          setActive(index);
          if (index === null && focusedSeries === undefined) setPointerSeries(null);
        }}
        pick={(x, y, size) => {
          const g = geometryFor(size.width, size.height);
          const index = g.indexAt(x);
          if (index !== null && multi) {
            const near = nearestSeries(
              visible.map((key) => {
                const v = valuesOf(key)[index];
                return v === null ? null : g.y(v);
              }),
              y,
            );
            const key = near === null ? null : visible[near];
            if (key !== focusKey) setFocus(key);
          }
          return index;
        }}
        label={label}
        describe={describe ?? describePoint}
        table={{ caption: label, columns, rows: tableRows }}
        keys={
          span || windowed
            ? (key, at) => {
                const stepped = windowed ? stepInWindow(key, at, lo, hi) : stepAll(key, at, count);
                if (!span || guessing.revealed) return windowed ? stepped : undefined;
                // Up, Down and the Page keys draw the guess at a hidden point; stepping onto
                // one gives it a value to set.
                if (at !== null && guessing.key(at, key)) return at;
                if (stepped !== undefined) {
                  guessing.enter(stepped);
                  return stepped;
                }
                return undefined;
              }
            : undefined
        }
        className={styles.frame}
      >
        {!tile && (
          <Axes
            geometryFor={geometryFor}
            names={names}
            ticks={ticks}
            formatTick={formatTick}
            valueAxis={valueAxis}
            strong={callout?.index ?? null}
            shown={viewIndices(count, view)}
          />
        )}
        {!tile && (
          <References
            geometryFor={geometryFor}
            clipped={zoomedNow}
            references={references}
            ranges={ranges}
            events={[
              ...events,
              ...(forecast !== null && forecastLabel
                ? [{ index: Math.max(0, forecast - 1), label: forecastLabel }]
                : []),
            ]}
          />
        )}
        <span ref={focusLine} className={styles.focusLine} aria-hidden="true" />
        <LineMarks
          key={material}
          theme={theme}
          replay={replay}
          scene={scene}
          onFrame={onFrame}
          material={material}
        />
        <svg className={styles.leaders} aria-hidden="true">
          <path ref={leaders} />
        </svg>
        {burnTip &&
          visible.map((key) => (
            <FocusMarker
              key={key}
              ref={(element) => {
                if (element) latestMarkers.current.set(key, element);
                else latestMarkers.current.delete(key);
              }}
              colour={colourOf(key)}
              variant="latest"
              visible={false}
            />
          ))}
        <FocusMarker ref={focusMarker} colour={colourOf(lead)} variant="focus" visible={false} />
        {lineValueLabelIndices(basePriorities, active, !!variant).map((i) => {
          const value = leadValues[i];
          if (value === null || value === undefined) return null;
          return (
            <ValueLabel
              key={`v${i}`}
              ref={(element) => {
                valueLabels.ref(`v${i}`)(element);
                if (element) labelEls.current.set(`v${i}`, element);
                else labelEls.current.delete(`v${i}`);
              }}
              active={active === i}
            >
              {callout?.index === i ? (
                <KeyValue figure={fmt(value, roles.figureL)} note={callout.note} />
              ) : (
                fmt(value, `${roles.figureS} ${roles.lift}`)
              )}
            </ValueLabel>
          );
        })}
        {mode !== "none" &&
          endKeys.map((key) => {
            const value = endValueOf(key);
            return (
              <div
                key={key}
                ref={endRef(key)}
                className={styles.endLabel}
                data-shown="false"
                aria-hidden="true"
              >
                <span className={`${styles.endName} ${roles.label}`}>{endName(key)}</span>
                {mode === "full" && value !== null && (
                  <span className={styles.endValue}>{fmt(value)}</span>
                )}
              </div>
            );
          })}
        {span && guessKey && anchorValue !== null && (
          <GuessLayer
            span={span}
            anchorValue={anchorValue}
            geometryFor={geometryFor}
            guessing={guessing}
            title={(i) => names[i]}
            fmt={fmt}
          />
        )}
        {variant && active !== null && data[active] && !(guessKey && isHidden(active)) && (
          <LineTooltipCard
            tipRef={tip}
            variant={variant}
            index={active}
            title={title(active)}
            visible={visible}
            focusKey={focusKey}
            lead={lead}
            valuesOf={valuesOf}
            seriesName={seriesName}
            colourOf={colourOf}
            compare={compare}
            compareValues={compareValues}
            compareColour={compare && config[compare]?.colors ? colourOf(compare) : colourOf(lead)}
            bandValues={bandValues}
            forecast={isForecast(active)}
            moments={events.filter((event) => event.index === active)}
            format={format}
            fmt={fmt}
            guess={span && active >= span[0] && active <= span[1] ? guessed(active) : null}
          />
        )}
      </ChartFrame>
      {span && guessKey && (
        <ChartScope theme={theme}>
          <GuessControls
            complete={guessing.complete}
            revealed={guessing.revealed}
            result={guessing.result}
            onReveal={guessing.reveal}
            onReset={guessing.reset}
            verdict={
              guessing.result && guessProp?.verdict ? guessProp.verdict(guessing.result) : undefined
            }
          />
        </ChartScope>
      )}
      {brush && count > 1 && (
        <BrushStrip
          theme={theme}
          height={brush.height}
          insets={{ left: insets.left, right: insets.right }}
          extent={[0, count - 1]}
          range={range}
          onRangeChange={setRange}
          snap="integer"
          minSpan={minPoints - 1}
          colour={colourOf(lead)}
          lines={visible.map((key) => ({ key, colour: colourOf(key), values: valuesOf(key) }))}
          format={(v) => <span>{names[Math.round(v)]}</span>}
          describe={(r) =>
            r
              ? `${title(Math.round(r[0]))} to ${title(Math.round(r[1]))}, ${Math.round(r[1] - r[0]) + 1} of ${count} points`
              : `All ${count} points, ${title(0)} to ${title(count - 1)}`
          }
          label={brush.label ?? "Choose the range shown"}
        />
      )}
      {showLegend && (
        <ChartScope theme={theme} className={`${styles.legend} ${roles.caption}`}>
          <Legend
            items={legendItems}
            hidden={hidden}
            onToggle={(key) => {
              if (key.startsWith(COMPARE)) return;
              setHidden((was) => {
                const next = new Set(was);
                if (next.has(key)) next.delete(key);
                else if (keys.length - next.size > 1) next.add(key);
                return next;
              });
            }}
          />
        </ChartScope>
      )}
    </div>
  );
}

/** Arrow keys, Home and End over every point, as the frame steps them. */
function stepAll(key: string, active: number | null, count: number) {
  const from = active ?? -1;
  if (key === "ArrowRight") return (from + 1) % count;
  if (key === "ArrowLeft") return (from - 1 + count) % count;
  if (key === "Home") return 0;
  if (key === "End") return count - 1;
  return undefined;
}

/** The value the guess starts from: the last known reading before `from`. */
function anchorOf(values: readonly Value[], from: number): number | null {
  for (let i = from - 1; i >= 0; i--) if (values[i] !== null) return values[i];
  return null;
}

/** Room above the real values, so a guess may run higher than the truth did and the axis doesn't
 * give the answer away. */
function guessHeadroom(values: readonly Value[]): number[] {
  const known = values.filter((v): v is number => v !== null && Number.isFinite(v));
  if (!known.length) return [];
  const lo = Math.min(...known),
    hi = Math.max(...known);
  return [hi + (hi - lo || Math.abs(hi) || 1) * 0.2];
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

/* ——— Axes ——— */

function Axes({
  geometryFor,
  names,
  ticks,
  formatTick,
  valueAxis,
  strong,
  shown,
}: {
  geometryFor: (width: number, height: number) => LineGeometry;
  names: readonly string[];
  ticks: readonly number[];
  formatTick: (value: number) => string;
  valueAxis: ValueAxis;
  /** The called-out point's index: its time is set in the first ink at rest. */
  strong: number | null;
  /** The indices in view, [first, last]: only their names show (a brushed window). */
  shown: readonly [number, number];
}) {
  const { size, active } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const labels = lineTimeLabelPlan({
    names,
    width: size.width,
    plotBottom: g.plot.bottom,
    step: g.step,
    position: g.x,
    active,
    shown,
  });
  return (
    <>
      <Gridlines
        values={ticks.filter((t) => g.y(t) >= g.plot.top - 1 && g.y(t) <= g.plot.bottom + 1)}
        position={g.y}
        format={formatTick}
        mode={valueAxis}
      />
      <div className={styles.times} aria-hidden="true">
        {labels.map((label) => {
          if (!label) return null;
          return (
            <span
              key={label.index}
              className={`${styles.time} ${roles.micro}`}
              data-active={label.active}
              data-strong={label.index === strong}
              style={{ left: label.left, top: label.top }}
            >
              <NameText text={label.name} />
            </span>
          );
        })}
      </div>
    </>
  );
}

function References({
  geometryFor,
  clipped = false,
  references,
  ranges,
  events: allEvents,
}: {
  geometryFor: (width: number, height: number) => LineGeometry;
  /** A brushed window: events outside the plot are left off. */
  clipped?: boolean;
  references: readonly LineReference[];
  ranges: readonly LineRange[];
  events: readonly LineEvent[];
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const events = clipped
    ? allEvents.filter((e) => g.x(e.index) >= g.plot.left - 1 && g.x(e.index) <= g.plot.right + 1)
    : allEvents;
  // Names that would collide are left off (the hairline stays and the tooltip names the moment).
  const named = eventLabelVisibility(
    events.map((event) => ({
      x: g.x(event.index),
      width: textWidth(event.label, TYPE.micro) + 14,
    })),
  );
  return (
    <>
      {ranges.map((range, i) => (
        <ReferenceBand
          key={`range-${i}`}
          from={range.from}
          to={range.to}
          position={g.y}
          label={range.label}
          tone={range.tone}
        />
      ))}
      {references.map((reference, i) => (
        <ReferenceLine
          key={`reference-${i}`}
          value={reference.value}
          position={g.y}
          label={reference.label}
          tone={reference.tone}
          dashed={reference.dashed}
        />
      ))}
      {events.map((event, i) => (
        <EventMarker
          key={`event-${i}`}
          x={g.x(event.index)}
          label={named[i] ? event.label : undefined}
          tone={event.tone}
        />
      ))}
    </>
  );
}

/* ——— Draw your guess: the drawing surface and the value at the pointer ——— */

function GuessLayer({
  span,
  anchorValue,
  geometryFor,
  guessing,
  title,
  fmt,
}: {
  span: GuessSpan;
  anchorValue: number;
  geometryFor: (width: number, height: number) => LineGeometry;
  guessing: ReturnType<typeof useGuess>;
  title: (index: number) => string;
  fmt: (value: number, className?: string) => ReactNode;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const geo = geometryFor(size.width, size.height);
  const ax = geo.x(span[0] - 1),
    ay = geo.y(anchorValue);
  const drawn = guessing.guess.some((v, i) => v !== null && i >= span[0] && i <= span[1]);
  const { drawing } = guessing;
  return (
    <>
      <GuessZone
        rect={{
          left: ax,
          top: geo.plot.top - 8,
          right: Math.min(size.width, geo.x(span[1]) + 12),
          bottom: geo.plot.bottom + 8,
        }}
        anchor={{ x: ax, y: ay }}
        drawn={drawn}
        revealed={guessing.revealed}
        {...guessing.zone}
      />
      {drawing && (
        <DragReadout
          x={drawing.point.x}
          y={drawing.point.y}
          bounds={{ left: 0, top: 0, right: size.width, bottom: geo.plot.bottom }}
          note={<span className={roles.micro}>{title(drawing.index)}</span>}
        >
          {fmt(drawing.value, roles.figureM)}
        </DragReadout>
      )}
    </>
  );
}

/* ——— Marks ——— */

/** The lines (light, or flat strokes), in the core's mark surface. */
function LineMarks(props: {
  theme: Theme;
  replay: number;
  scene: (width: number, height: number) => LineScene;
  onFrame: (frame: LineFrame, width: number, height: number) => void;
  material: "light" | "flat";
}) {
  const { box, svg } = useLineMarks(props);
  return <MarkSurface box={box} svg={svg} />;
}
