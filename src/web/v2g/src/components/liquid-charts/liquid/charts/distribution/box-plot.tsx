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
  arrived,
  CategoryAxis,
  ChartFrame,
  ChartState,
  ChartTooltip,
  cssRgb as css,
  cssToRgb,
  formatValue,
  Gridlines,
  mixRgb,
  mutedText,
  noop,
  placeTooltip,
  seriesColour,
  stagger,
  textWidth,
  tickFormatter,
  TooltipFoot,
  TYPE,
  useActive,
  useChartFrame,
  useValueLabels,
  ValueLabel,
  valueTicks,
  type BarFrame,
  type BarMark,
  type ChartConfig,
  type DotMark,
  type Insets,
  type LabelMode,
  type Rect,
  type Rgb,
  type StyleSpec,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  boxGeometry,
  boxModel,
  DENSITY,
  fanOut,
  medianMark,
  nameVisibility,
  type BoxGeometry,
  type BoxModel,
  type BoxStats,
  type DistributionDensity,
  type DistributionFormat,
  type DistributionLayout,
} from "./layout";
import {
  forwardRef,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ForwardedRef,
  type ReactNode,
} from "react";
import { BarLayer, Fig, Outliers, plain, RowNames, XValueAxis } from "./parts";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./distribution.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-distribution-");

type BoxRow = Record<string, unknown>;

export type BoxPlotProps<Row extends BoxRow> = {
  data: readonly Row[];
  /** Colours and names for each series; colours come only from here. */
  config: ChartConfig;
  /** The field that names each row (the category axis). */
  categoryKey: keyof Row & string;
  /** Fields holding each series' raw values (an array) or precomputed quartiles (`BoxStats`), one
   * box per series side by side. Default: every config key except `categoryKey`. */
  series?: readonly (keyof Row & string)[];
  /** A longer name for the tooltip and screen readers. */
  categoryTitle?: (row: Row, index: number) => string;
  /** Boxes standing on a value axis (`vertical`, the default) or lying along it. */
  layout?: DistributionLayout;
  /** Whiskers reach the furthest value within this many IQRs of the box (Tukey: 1.5). */
  whisker?: number;
  domain?: readonly [number, number];
  includeZero?: boolean;
  /** Draw values past the whiskers as glass beads. Default true. */
  outliers?: boolean;
  /** What each value is, for the tooltip and screen readers. */
  unit?: { one: string; many: string };
  format?: DistributionFormat;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: DistributionDensity;
  /** The box in focus: its index in data order, category by category, series within. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  labels?: LabelMode;
  tooltip?: boolean;
  /** The thickest a box may be, px. */
  maxThickness?: number;
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  replay?: number;
  label: string;
  describe?: (index: number) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.56, 0.56];
const FIELDS = ["q1", "median", "q3", "low", "high"] as const;

/** Values that spring to new targets, re-rendering each frame while they move (a few numbers per
 * box). Reduced motion settles them at once. */
function useSprung(target: readonly number[]): readonly number[] {
  const key = target.join(",");
  const [shown, setShown] = useState<readonly number[]>(target);
  const current = useRef<readonly number[]>(target);
  useEffect(() => {
    const goal = key ? key.split(",").map(Number) : [];
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let values = [...current.current];
    if (reduced || values.length !== goal.length) {
      // Nothing to spring from (or no motion wanted): settle on the next frame.
      const raf = requestAnimationFrame(() => {
        current.current = goal;
        setShown(goal);
      });
      return () => cancelAnimationFrame(raf);
    }
    if (values.every((v, i) => Object.is(v, goal[i]))) return;
    const finite = goal.filter(Number.isFinite);
    const rest = (Math.max(...finite, 0) - Math.min(...finite, 0) || 1) * 1e-4;
    const velocity = goal.map(() => 0);
    let raf = 0,
      last = 0;
    const tick = (now: number) => {
      const dt = last ? Math.min(1 / 30, (now - last) / 1000) : 1 / 60;
      last = now;
      let moving = false;
      values = values.map((v, i) => {
        const g = goal[i];
        if (!Number.isFinite(v) || !Number.isFinite(g)) return g;
        let x = v,
          vel = velocity[i];
        for (let s = 0; s < 4; s++) {
          vel += (110 * (g - x) - 21 * vel) * (dt / 4);
          x += vel * (dt / 4);
        }
        if (Math.abs(g - x) < rest && Math.abs(vel) < rest * 10) {
          velocity[i] = 0;
          return g;
        }
        velocity[i] = vel;
        moving = true;
        return x;
      });
      current.current = values;
      setShown(values);
      if (moving) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [key]);
  // A change of shape shows the new values at once.
  return shown.length === target.length ? shown : target;
}

/**
 * Box plots in glass: each box spans the middle half (Q1 to Q3) with its median engraved in the
 * glass; whiskers are thin flat strokes out to the furthest values inside the fences, and values
 * past them are small glass beads. From raw values or precomputed quartiles; standing or lying;
 * several series side by side per category. Boxes spring between data.
 */
export function BoxPlot<Row extends BoxRow>({
  data,
  config,
  categoryKey,
  series,
  categoryTitle,
  layout = "vertical",
  whisker = 1.5,
  domain,
  includeZero = false,
  outliers = true,
  unit = { one: "value", many: "values" },
  format = { kind: "number" },
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  maxThickness,
  material,
  loading = false,
  empty,
  error,
  replay = 0,
  label,
  describe,
  className,
}: BoxPlotProps<Row>) {
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);
  const vertical = layout === "vertical";
  const keys: readonly string[] = useMemo(
    () => series ?? Object.keys(config).filter((key) => key !== categoryKey),
    [series, config, categoryKey],
  );
  const ticksWanted = DENSITY[density].ticks;
  const target = useMemo(
    () =>
      boxModel(
        data.map((row) => keys.map((key) => row[key] as readonly number[] | BoxStats | null)),
        { whisker, domain, includeZero, tickCount: ticksWanted },
      ),
    [data, keys, whisker, domain, includeZero, ticksWanted],
  );
  // The boxes spring between data: their five numbers and the domain ease together.
  const flat = target.boxes.flatMap((b) => FIELDS.map((f) => b.stats[f]));
  const sprung = useSprung([...flat, target.domain[0], target.domain[1]]);
  const model: BoxModel =
    sprung.length === flat.length + 2
      ? {
          ...target,
          domain: [sprung[flat.length], sprung[flat.length + 1]],
          boxes: target.boxes.map((b, i) => ({
            ...b,
            stats: {
              ...b.stats,
              ...Object.fromEntries(FIELDS.map((f, k) => [f, sprung[i * FIELDS.length + k]])),
            } as BoxStats,
          })),
        }
      : target;
  const count = model.boxes.length;
  const frameHeight = height ?? DENSITY[density].height;
  const ticks = valueTicks(target.domain, ticksWanted);
  const formatTick = tickFormatter(format, target.domain);
  const names = data.map((row) => String(row[categoryKey] ?? ""));
  const title = (i: number) => categoryTitle?.(data[i], i) ?? names[i];
  const seriesName = (key: string) => config[key]?.label ?? key;
  const colourOf = (key: string) => seriesColour(config, key, theme);
  const tints = keys.map((key) => cssToRgb(colourOf(key)) ?? FALLBACK);
  const widestName = names.reduce((w, n) => Math.max(w, textWidth(n, TYPE.label)), 0);
  const insets: Insets = vertical
    ? {
        left: Math.max(28, ...ticks.map((t) => textWidth(formatTick(t), TYPE.micro) + 12)),
        right: 12,
        top: 14,
        bottom: 28,
      }
    : { left: Math.min(160, widestName + 16), right: 18, top: 20, bottom: 26 };
  const cap = maxThickness ?? DENSITY[density].column;
  const geometryFor = (width: number, h: number) =>
    boxGeometry(model, { width, height: h, insets, layout, maxThickness: cap });
  const pace = stagger(count);
  const lit = (i: number) => (active === null || active === i ? 1 : 0);

  const layoutMarks = (width: number, h: number): BarMark[] =>
    geometryFor(width, h).boxes.map((box, i) => {
      const length = Math.abs(box.q3 - box.q1);
      const mark = medianMark(box.stats);
      return {
        key: box.key,
        cross: box.cross,
        base: box.q1,
        thickness: box.thickness,
        length: Math.max(1, length),
        direction: vertical ? "up" : "right",
        tint: tints[box.series] ?? FALLBACK,
        lit: lit(i),
        marks: mark === null ? undefined : [mark],
        delay: box.category * pace + box.series * 0.05,
      };
    });

  const outlierLayout = (width: number, h: number): DotMark[] => {
    if (!outliers) return [];
    const g = geometryFor(width, h);
    return g.boxes.flatMap((box, i) => {
      const r = Math.max(2.5, Math.min(4, box.thickness * 0.1));
      const offsets = fanOut(box.outliers, r);
      return box.outliers.map((at, k) => ({
        key: `${box.key}-${k}`,
        x: vertical ? box.cross + offsets[k] : at,
        y: vertical ? at : box.cross + offsets[k],
        r,
        tint: tints[box.series] ?? FALLBACK,
        lit: lit(i),
        delay: 0.55 + box.category * pace,
      }));
    });
  };

  const onFrame = (frames: BarFrame[], width: number, h: number) => {
    const g = geometryFor(width, h);
    const byKey = new Map(frames.map((f) => [f.key, f]));
    const medians = model.boxes.map((b) => b.stats.median);
    let hi = -1,
      lo = -1;
    medians.forEach((m, i) => {
      if (hi < 0 || m > medians[hi]) hi = i;
      if (lo < 0 || m < medians[lo]) lo = i;
    });
    const obstacles: Rect[] = g.boxes.map((box) => spanRect(box, vertical));
    valueLabels.place(
      g.boxes.map((box, i) => {
        const frame = byKey.get(box.key);
        const shown = frame ? arrived(frame) : false;
        const priority =
          // In focus, the tooltip carries the reading.
          active !== null
            ? 0
            : labels === "all"
              ? 1
              : labels === "auto" && (i === hi || i === lo)
                ? 1
                : 0;
        return vertical
          ? {
              id: `m${i}`,
              x: box.cross + box.thickness / 2,
              y: box.median,
              side: "right" as const,
              offset: 8,
              priority: shown ? priority : 0,
              lifted: active === i,
            }
          : {
              id: `m${i}`,
              x: box.median,
              y: box.cross - box.thickness / 2,
              side: "above" as const,
              offset: 6,
              priority: shown ? priority : 0,
              lifted: active === i,
            };
      }),
      {
        bounds: { left: g.plot.left, top: 0, right: width, bottom: g.plot.bottom },
        obstacles,
      },
    );
    if (tip.current && active !== null && active < count) {
      const box = g.boxes[active];
      const anchor = spanRect(box, vertical);
      placeTooltip(
        tip.current,
        anchor,
        { left: 4, top: 4, right: width - 4, bottom: h - 4 },
        { prefer: vertical ? "right" : "row" },
      );
    }
  };

  /* ——— States ——— */
  if (error || loading || !count) {
    const kind = error ? "error" : loading ? "loading" : "empty";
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
          kind={kind}
          shape={vertical ? "bars" : "rows"}
          message={kind === "error" ? (error === true ? undefined : error) : empty}
          bars={Math.max(3, Math.min(8, data.length || 5))}
        />
      </ChartFrame>
    );
  }

  /* ——— Reading aloud and the data table ——— */
  const text = (v: number) => formatValue(v, format);
  const boxName = (i: number) => {
    const box = target.boxes[i];
    const name = title(box.category);
    return keys.length > 1
      ? `${name}, ${plain(seriesName(keys[box.series]), keys[box.series])}`
      : name;
  };
  const describeBox = (i: number) => {
    const s = target.boxes[i].stats;
    const extra = [
      s.n !== undefined ? `${s.n} ${s.n === 1 ? unit.one : unit.many}` : "",
      s.outliers?.length ? `${s.outliers.length} beyond the whiskers` : "",
    ].filter(Boolean);
    return `${boxName(i)}: median ${text(s.median)}, middle half ${text(s.q1)} to ${text(s.q3)}, whiskers ${text(s.low)} to ${text(s.high)}${extra.length ? `; ${extra.join(", ")}` : ""}.`;
  };
  const columns = ["Group", "Low", "Q1", "Median", "Q3", "High", "Outliers"];
  const tableRows = target.boxes.map((box, i) => [
    boxName(i),
    text(box.stats.low),
    text(box.stats.q1),
    text(box.stats.median),
    text(box.stats.q3),
    text(box.stats.high),
    String(box.stats.outliers?.length ?? 0),
  ]);

  const spec: StyleSpec = {
    geometry: "cartesian",
    marks: ["solid", "stroke"],
    axis: "discrete",
    measure: "distribution",
    series: keys.length,
    markCount: count,
    density,
  };
  const activeBox = active !== null && active < count ? target.boxes[active] : null;

  return (
    <ChartFrame
      credit={<LiquidCredit />}
      theme={theme}
      height={frameHeight}
      insets={insets}
      count={count}
      active={active}
      onActiveChange={setActive}
      pick={(x, y, size) =>
        pickBox(geometryFor(size.width, size.height), vertical ? x : y, vertical)
      }
      label={label}
      describe={describe ?? describeBox}
      table={{ caption: label, columns, rows: tableRows }}
      className={`${styles.frame} ${className ?? ""}`}
    >
      {vertical ? (
        <VerticalAxis
          geometryFor={geometryFor}
          ticks={ticks}
          format={formatTick}
          names={names}
          activeCategory={activeBox?.category ?? null}
        />
      ) : (
        <>
          <XValueAxis ticks={ticks} domain={model.domain} insets={insets} format={formatTick} />
          <RowNames
            names={names}
            at={(width, height) => geometryFor(width, height).slots.centre}
            active={activeBox?.category ?? null}
          />
        </>
      )}
      <Whiskers
        key={`w-${replay}`}
        geometryFor={geometryFor}
        vertical={vertical}
        colour={(s) => tints[s] ?? FALLBACK}
        theme={theme}
        active={active}
        pace={pace}
      />
      <BarLayer
        theme={theme}
        replay={replay}
        spec={spec}
        material={material}
        smallestFor={(width, h) => geometryFor(width, h).thickness}
        layout={layoutMarks}
        onFrame={onFrame}
      />
      {outliers && <Outliers theme={theme} replay={replay} layout={outlierLayout} />}
      {target.boxes.map((box, i) => (
        <ValueLabel key={`m${i}`} ref={valueLabels.ref(`m${i}`)} active={active === i}>
          <Fig
            value={box.stats.median}
            format={format}
            className={`${roles.figureS} ${roles.lift}`}
          />
        </ValueLabel>
      ))}
      {tooltip && activeBox && active !== null && (
        <BoxTip
          ref={tip}
          title={boxName(active)}
          stats={activeBox.stats}
          colour={colourOf(keys[activeBox.series])}
          format={format}
          unit={unit}
        />
      )}
    </ChartFrame>
  );
}

/** A box with its whiskers, as a rect in frame px. */
function spanRect(
  box: { cross: number; thickness: number; low: number; high: number },
  vertical: boolean,
): Rect {
  const a = Math.min(box.low, box.high),
    b = Math.max(box.low, box.high);
  const half = box.thickness / 2;
  return vertical
    ? { left: box.cross - half, right: box.cross + half, top: a, bottom: b }
    : { left: a, right: b, top: box.cross - half, bottom: box.cross + half };
}

/** The box under a px across the categories: the nearest box within its category's slot. */
function pickBox(g: BoxGeometry, px: number, vertical: boolean): number | null {
  void vertical;
  const category = g.slots.indexAt(px);
  if (category === null) return null;
  let best: number | null = null,
    distance = Infinity;
  g.boxes.forEach((box, i) => {
    if (box.category !== category) return;
    const d = Math.abs(box.cross - px);
    if (d < distance) {
      distance = d;
      best = i;
    }
  });
  return best;
}

/* ——— Axes ——— */

function VerticalAxis({
  geometryFor,
  ticks,
  format,
  names,
  activeCategory,
}: {
  geometryFor: (width: number, height: number) => BoxGeometry;
  ticks: readonly number[];
  format: (value: number) => string;
  names: readonly string[];
  activeCategory: number | null;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const widest = names.reduce((w, n) => Math.max(w, textWidth(n, TYPE.label)), 0);
  const visible = nameVisibility(names.length, g.slots.step, widest, activeCategory);
  return (
    <>
      <Gridlines values={ticks} position={g.value} format={format} />
      <CategoryAxis
        labels={names.map((name, i) => (visible[i] ? name : ""))}
        position={g.slots.centre}
        active={activeCategory}
      />
    </>
  );
}

/* ——— Whiskers: thin flat strokes, drawn out from the box once it has filled ——— */

function Whiskers({
  geometryFor,
  vertical,
  colour,
  theme,
  active,
  pace,
}: {
  geometryFor: (width: number, height: number) => BoxGeometry;
  vertical: boolean;
  colour: (series: number) => Rgb;
  theme: Theme;
  active: number | null;
  pace: number;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const ink: Rgb = theme === "dark" ? [1, 1, 1] : [0.08, 0.08, 0.08];
  return (
    <svg className={styles.svg} aria-hidden="true">
      {g.boxes.map((box, i) => {
        const tone = mixRgb(colour(box.series), ink, theme === "dark" ? 0.3 : 0.2);
        const stroke = active === null || active === i ? css(tone) : "var(--chart-ink-3)";
        const opacity = active === null || active === i ? 0.85 : 0.4;
        const capHalf = Math.max(3, box.thickness * 0.22);
        const delay = `${0.62 + box.category * pace}s`;
        const line = (from: number, to: number) =>
          vertical
            ? { x1: box.cross, x2: box.cross, y1: from, y2: to }
            : { x1: from, x2: to, y1: box.cross, y2: box.cross };
        const capAt = (at: number) =>
          vertical
            ? { x1: box.cross - capHalf, x2: box.cross + capHalf, y1: at, y2: at }
            : { x1: at, x2: at, y1: box.cross - capHalf, y2: box.cross + capHalf };
        return (
          <g key={box.key} style={{ opacity }}>
            {[
              [box.q3, box.high],
              [box.q1, box.low],
            ].map(([from, to], k) =>
              Math.abs(to - from) < 0.5 ? null : (
                <line
                  key={k}
                  {...line(from, to)}
                  pathLength={1}
                  className={`${styles.whisker} ${styles.whiskerDraw}`}
                  style={{ stroke, animationDelay: delay }}
                />
              ),
            )}
            {[box.high, box.low].map((at, k) => (
              <line
                key={`c${k}`}
                {...capAt(at)}
                className={styles.cap}
                style={{ stroke, animationDelay: `${0.62 + 0.4 + box.category * pace}s` }}
              />
            ))}
          </g>
        );
      })}
    </svg>
  );
}

/* ——— Tooltip ——— */

const BoxTip = forwardRef(function BoxTip(
  {
    title,
    stats,
    colour,
    format,
    unit,
  }: {
    title: string;
    stats: BoxStats;
    colour: string;
    format: DistributionFormat;
    unit: { one: string; many: string };
  },
  ref: ForwardedRef<HTMLDivElement>,
) {
  const range = (a: number, b: number) => (
    <span className={styles.between}>
      <Fig value={a} format={format} className={roles.figureS} />
      <span className={mutedText}>–</span>
      <Fig value={b} format={format} className={roles.figureS} />
    </span>
  );
  const rows: TooltipRow[] = [
    { label: "Median", color: colour, value: <Fig value={stats.median} format={format} /> },
    { label: "Middle half", color: colour, muted: true, value: range(stats.q1, stats.q3) },
    {
      label: "Whiskers",
      color: "var(--chart-ink-3)",
      muted: true,
      value: range(stats.low, stats.high),
    },
  ];
  if (stats.mean !== undefined && Number.isFinite(stats.mean))
    rows.push({
      label: "Mean",
      color: "var(--chart-ink-3)",
      muted: true,
      value: <Fig value={stats.mean} format={format} />,
    });
  const outliers = stats.outliers?.length ?? 0;
  const foot = [
    stats.n !== undefined
      ? `${formatValue(stats.n, { kind: "number" })} ${stats.n === 1 ? unit.one : unit.many}`
      : "",
    outliers ? `${outliers} beyond the whiskers` : "",
  ].filter(Boolean);
  return (
    <ChartTooltip
      ref={ref}
      title={title}
      rows={rows}
      footer={foot.length ? <TooltipFoot>{foot.join(" · ")}</TooltipFoot> : undefined}
    />
  );
});
