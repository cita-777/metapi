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
  CategoryAxis,
  ChartFrame,
  ChartState,
  ChartTooltip,
  cssRgb as css,
  cssToRgb,
  FocusMarker,
  formatValue,
  Gridlines,
  mixRgb,
  mutedText,
  noop,
  placeTooltip,
  seriesColour,
  textWidth,
  tickFormatter,
  TYPE,
  useActive,
  useChartFrame,
  valueTicks,
  type ChartConfig,
  type Insets,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  DENSITY,
  densityAt,
  densityModel,
  densityStep,
  perLabel,
  nameVisibility,
  nearestStop,
  stopsFor,
  violinGeometry,
  type DensityModel,
  type DistributionDensity,
  type DistributionFormat,
  type DistributionLayout,
  type ViolinGeometry,
  type ViolinScale,
} from "./layout";
import { forwardRef, useMemo, useRef, useState, type ForwardedRef, type ReactNode } from "react";
import { axisKeys, Fig, LiquidLayer, moveMarker, RowNames, XValueAxis } from "./parts";
import { shareAtOrBelow, type Bandwidth, type Bounds } from "./stats";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import type { LiquidFrame, LiquidShape } from "./liquid-shapes";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./distribution.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-distribution-");

type ViolinRow = Record<string, unknown>;

export type ViolinProps<Row extends ViolinRow> = {
  data: readonly Row[];
  /** Colours and names; colours come only from here. */
  config: ChartConfig;
  /** The field that names each violin. */
  categoryKey: keyof Row & string;
  /** The field holding each violin's raw values (an array of numbers). */
  valueKey: keyof Row & string;
  /** A field naming each row's config key (its colour). Default: the first config key for all. */
  colorKey?: keyof Row & string;
  categoryTitle?: (row: Row, index: number) => string;
  /** Violins standing on a value axis (`vertical`, the default) or lying along one. */
  layout?: DistributionLayout;
  /** The kernel's bandwidth in value units, or a rule (Silverman's by default). */
  bandwidth?: Bandwidth;
  /** Hard limits the values can't pass (durations start at 0); the density reflects at them. */
  bounds?: Bounds;
  /** `area`: one density scale for all, so each violin holds the same area (default); `width`:
   * each as wide as the slot allows. */
  scale?: ViolinScale;
  /** The quartiles inside each violin: the middle half lit, the median engraved. Default true. */
  quartiles?: boolean;
  domain?: readonly [number, number];
  unit?: { one: string; many: string };
  format?: DistributionFormat;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: DistributionDensity;
  /** The violin in focus (a data index). */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  tooltip?: boolean;
  material?: "liquid" | "flat";
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  replay?: number;
  label: string;
  describe?: (index: number) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.56, 0.56];
const WHITE: Rgb = [1, 1, 1];
const INK: Rgb = [0.08, 0.08, 0.08];

/**
 * Violins poured in liquid: each group's kernel density mirrored about its spine, standing on a
 * value axis or lying along one. Inside, the middle half is a lit band and the median an engraved
 * bar. Focus lights one violin and smokes the rest; the pointer (or Up and Down) reads the density
 * at any value: how much of the group lies there, and how much lies below.
 */
export function Violin<Row extends ViolinRow>({
  data,
  config,
  categoryKey,
  valueKey,
  colorKey,
  categoryTitle,
  layout = "vertical",
  bandwidth = "silverman",
  bounds = {},
  scale = "area",
  quartiles = true,
  domain,
  unit = { one: "value", many: "values" },
  format = { kind: "number" },
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  tooltip = true,
  material,
  loading = false,
  empty,
  error,
  replay = 0,
  label,
  describe,
  className,
}: ViolinProps<Row>) {
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const [probe, setProbe] = useState<number | null>(null);
  const tip = useRef<HTMLDivElement>(null);
  const marker = useRef<HTMLSpanElement>(null);
  const slice = useRef<SVGLineElement>(null);
  const frameSize = useRef({ width: 0, height: 0 });
  const vertical = layout === "vertical";
  const ticksWanted = DENSITY[density].ticks;
  const groups = useMemo(
    () => data.map((row) => (Array.isArray(row[valueKey]) ? (row[valueKey] as number[]) : [])),
    [data, valueKey],
  );
  const model = useMemo(
    () => densityModel(groups, { bandwidth, bounds, domain, tickCount: ticksWanted, steps: 128 }),
    // Bounds are compared by value.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [groups, bandwidth, bounds.min, bounds.max, domain, ticksWanted],
  );
  const count = data.length;
  const frameHeight = height ?? DENSITY[density].height;
  const ticks = valueTicks(model.domain, ticksWanted);
  const formatTick = tickFormatter(format, model.domain);
  const stops = useMemo(() => stopsFor(model.domain, 80), [model.domain]);
  const names = data.map((row) => String(row[categoryKey] ?? ""));
  const title = (i: number) => categoryTitle?.(data[i], i) ?? names[i];
  const keys = Object.keys(config);
  const keyOf = (i: number) =>
    (colorKey ? String(data[i][colorKey] ?? "") : "") || keys[0] || "value";
  const colourOf = (i: number) => seriesColour(config, keyOf(i), theme);
  const tints = data.map((_, i) => cssToRgb(colourOf(i)) ?? FALLBACK);
  const widestName = names.reduce((w, n) => Math.max(w, textWidth(n, TYPE.label)), 0);
  const insets: Insets = vertical
    ? {
        left: Math.max(28, ...ticks.map((t) => textWidth(formatTick(t), TYPE.micro) + 12)),
        right: 10,
        top: 10,
        bottom: 28,
      }
    : { left: Math.min(160, widestName + 16), right: 16, top: 8, bottom: 26 };
  const geometryFor = (width: number, h: number) =>
    violinGeometry(model, {
      width,
      height: h,
      insets,
      layout,
      scale,
      maxWidth: DENSITY[density].violin,
    });
  const summary = (i: number) => model.summaries[i];
  const probeValue =
    active === null
      ? null
      : (probe ?? summary(active)?.median ?? model.grid[model.grid.length >> 1]);

  const shapes = (width: number, h: number): LiquidShape[] => {
    const g = geometryFor(width, h);
    return model.curves.map((curve, i) => ({
      key: `v${i}`,
      axis: vertical ? "y" : "x",
      from: g.from,
      to: g.to,
      base: g.spines[i],
      values: curve,
      scale: g.scales[i],
      mirror: true,
      tint: tints[i],
      lit: active === null || active === i ? 1 : 0,
      focus: active === i && probeValue !== null ? g.value(probeValue) : null,
      delay: i * 0.12,
      depth: 0.55,
    }));
  };

  const onFrame = (f: LiquidFrame) => {
    frameSize.current = { width: f.width, height: f.height };
    const g = geometryFor(f.width, f.height);
    const shape = active !== null ? f.shapes.get(`v${active}`) : undefined;
    let point: { x: number; y: number } | null = null;
    if (shape && active !== null && probeValue !== null) {
      const at = g.value(probeValue);
      const half = shape.heightAt(at);
      const spine = g.spines[active];
      if (half > 0.5) point = vertical ? { x: spine + half, y: at } : { x: at, y: spine - half };
      const line = slice.current;
      if (line) {
        const a = spine - half,
          b = spine + half;
        line.setAttribute("x1", String(vertical ? a : at));
        line.setAttribute("x2", String(vertical ? b : at));
        line.setAttribute("y1", String(vertical ? at : a));
        line.setAttribute("y2", String(vertical ? at : b));
        line.style.opacity = half > 2 ? "" : "0";
      }
    } else if (slice.current) slice.current.style.opacity = "0";
    moveMarker(marker.current, point);
    if (tip.current && active !== null) {
      const spine = g.spines[active];
      const s = summary(active);
      const lo = g.value(s?.min ?? model.domain[0]),
        hi = g.value(s?.max ?? model.domain[1]);
      const anchor = vertical
        ? {
            left: spine - g.half,
            right: spine + g.half,
            top: Math.min(lo, hi),
            bottom: Math.max(lo, hi),
          }
        : {
            left: Math.min(lo, hi),
            right: Math.max(lo, hi),
            top: spine - g.half,
            bottom: spine + g.half,
          };
      placeTooltip(
        tip.current,
        anchor,
        { left: 4, top: 4, right: f.width - 4, bottom: f.height - 4 },
        {
          prefer: vertical ? "right" : "row",
        },
      );
    }
  };

  /* ——— States ——— */
  const nothing = !groups.some((g) => g.some(Number.isFinite));
  if (error || loading || !count || nothing) {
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
          bars={Math.max(3, Math.min(8, count || 5))}
        />
      </ChartFrame>
    );
  }

  /* ——— Reading aloud and the data table ——— */
  const text = (v: number) => formatValue(v, format);
  const perStep = densityStep(model.domain);
  const perText = perLabel(perStep, format);
  const reading = (i: number, v: number) => {
    const share = shareAtOrBelow(model.sorted[i], v);
    const per = densityAt(model, model.curves[i], v) * perStep;
    return { share, per };
  };
  const describeViolin = (i: number) => {
    const s = summary(i);
    if (!s) return `${title(i)}: no data.`;
    const v = probeValue ?? s.median;
    const r = reading(i, v);
    return `${title(i)}: median ${text(s.median)}, middle half ${text(s.q1)} to ${text(s.q3)}, ${s.n} ${s.n === 1 ? unit.one : unit.many}. At ${text(v)}: ${formatValue(r.share, { kind: "percent" })} at or below, ${formatValue(r.per, { kind: "percent", decimals: 1 })} per ${perText}.`;
  };
  const columns = ["Group", "Count", "Min", "Q1", "Median", "Q3", "Max"];
  const tableRows = data.map((_, i) => {
    const s = summary(i);
    return s
      ? [title(i), String(s.n), text(s.min), text(s.q1), text(s.median), text(s.q3), text(s.max)]
      : [title(i), "0", "", "", "", "", ""];
  });
  const moveProbe = (direction: 1 | -1) => () => {
    if (active === null) return false;
    const from = nearestStop(stops, probeValue ?? stops[0]);
    setProbe(stops[Math.max(0, Math.min(stops.length - 1, from + direction))]);
    return true;
  };
  const keys2 = vertical
    ? { ArrowUp: moveProbe(1), ArrowDown: moveProbe(-1) }
    : { ArrowRight: moveProbe(1), ArrowLeft: moveProbe(-1) };

  return (
    <div className={styles.keys} onKeyDownCapture={axisKeys(keys2)}>
      <ChartFrame
        credit={<LiquidCredit />}
        theme={theme}
        height={frameHeight}
        insets={insets}
        count={count}
        active={active}
        onActiveChange={(i) => {
          if (i === null) setProbe(null);
          setActive(i);
        }}
        pick={(x, y, size) => {
          const g = geometryFor(size.width, size.height);
          const along = vertical ? y : x;
          const lo = Math.min(g.from, g.to) - 8,
            hi = Math.max(g.from, g.to) + 8;
          if (along < lo || along > hi) return null;
          return g.slots.indexAt(vertical ? x : y);
        }}
        onPointer={(point) => {
          if (!point || !frameSize.current.width) return;
          const g = geometryFor(frameSize.current.width, frameSize.current.height);
          const v = g.value.invert(vertical ? point.y : point.x);
          setProbe(stops[nearestStop(stops, v)]);
        }}
        label={label}
        describe={describe ?? describeViolin}
        table={{ caption: label, columns, rows: tableRows }}
        className={`${styles.frame} ${className ?? ""}`}
      >
        {vertical ? (
          <VerticalAxis geometryFor={geometryFor} ticks={ticks} format={formatTick} names={names} />
        ) : (
          <>
            <XValueAxis ticks={ticks} domain={model.domain} insets={insets} format={formatTick} />
            <RowNames
              names={names}
              at={(width, height) => {
                const g = geometryFor(width, height);
                return (i) => g.spines[i];
              }}
            />
          </>
        )}
        <LiquidLayer
          theme={theme}
          replay={replay}
          layout={shapes}
          onFrame={onFrame}
          flat={material === "flat"}
        />
        {quartiles && (
          <Quartiles
            key={`q-${replay}`}
            geometryFor={geometryFor}
            model={model}
            vertical={vertical}
            tints={tints}
            theme={theme}
            active={active}
          />
        )}
        <svg className={styles.svg} aria-hidden="true">
          <line
            ref={slice}
            className={styles.slice}
            style={{ stroke: active !== null ? css(tints[active]) : undefined, opacity: 0 }}
          />
        </svg>
        <FocusMarker
          ref={marker}
          colour={active !== null ? colourOf(active) : colourOf(0)}
          visible={false}
        />
        {tooltip && active !== null && probeValue !== null && summary(active) && (
          <ViolinTip
            ref={tip}
            title={title(active)}
            colour={colourOf(active)}
            summary={summary(active)!}
            at={probeValue}
            reading={reading(active, probeValue)}
            perText={perText}
            format={format}
            unit={unit}
          />
        )}
      </ChartFrame>
    </div>
  );
}

/* ——— Axes ——— */

function VerticalAxis({
  geometryFor,
  ticks,
  format,
  names,
}: {
  geometryFor: (width: number, height: number) => ViolinGeometry;
  ticks: readonly number[];
  format: (value: number) => string;
  names: readonly string[];
}) {
  const { size, active } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const widest = names.reduce((w, n) => Math.max(w, textWidth(n, TYPE.label)), 0);
  const visible = nameVisibility(names.length, g.slots.step, widest, active);
  return (
    <>
      <Gridlines values={ticks} position={g.value} format={format} />
      <CategoryAxis
        labels={names.map((name, i) => (visible[i] ? name : ""))}
        position={(i) => g.spines[i]}
        active={active}
      />
    </>
  );
}

/* ——— Inside each violin: the whisker range, the middle half lit, the median engraved ——— */

function Quartiles({
  geometryFor,
  model,
  vertical,
  tints,
  theme,
  active,
}: {
  geometryFor: (width: number, height: number) => ViolinGeometry;
  model: DensityModel;
  vertical: boolean;
  tints: readonly Rgb[];
  theme: Theme;
  active: number | null;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const dark = theme === "dark";
  return (
    <svg className={`${styles.svg} ${styles.inner}`} aria-hidden="true">
      {model.summaries.map((s, i) => {
        if (!s) return null;
        const on = active === null || active === i;
        const tint = on ? tints[i] : ([0.51, 0.51, 0.51] as Rgb);
        const spine = g.spines[i];
        const at = (v: number) => g.value(v);
        const seg = (a: number, b: number) =>
          vertical
            ? { x1: spine, x2: spine, y1: at(a), y2: at(b) }
            : { x1: at(a), x2: at(b), y1: spine, y2: spine };
        const across = (v: number, half: number) =>
          vertical
            ? { x1: spine - half, x2: spine + half, y1: at(v), y2: at(v) }
            : { x1: at(v), x2: at(v), y1: spine - half, y2: spine + half };
        const band = Math.max(3, Math.min(6, g.half * 0.09));
        return (
          <g key={i} style={{ opacity: on ? 1 : 0.55, transition: "opacity 200ms ease-out" }}>
            <line
              {...seg(s.low, s.high)}
              className={styles.spine}
              style={{ stroke: css(dark ? mixRgb(tint, WHITE, 0.35) : mixRgb(tint, INK, 0.25)) }}
            />
            <line
              {...seg(s.q1, s.q3)}
              className={styles.quartiles}
              style={{
                stroke: css(dark ? mixRgb(tint, WHITE, 0.45) : mixRgb(tint, INK, 0.1)),
                strokeWidth: band,
                filter: dark && on ? `drop-shadow(0 0 4px ${css(tint)})` : undefined,
              }}
            />
            <line
              {...across(s.median, band * 1.7)}
              className={styles.median}
              style={{
                stroke: dark ? "rgb(12 12 12)" : "rgb(255 255 255)",
                strokeWidth: 2,
              }}
            />
          </g>
        );
      })}
    </svg>
  );
}

/* ——— Tooltip ——— */

const ViolinTip = forwardRef(function ViolinTip(
  {
    title,
    colour,
    summary,
    at,
    reading,
    perText,
    format,
    unit,
  }: {
    title: string;
    colour: string;
    summary: NonNullable<DensityModel["summaries"][number]>;
    at: number;
    reading: { share: number; per: number };
    perText: string;
    format: DistributionFormat;
    unit: { one: string; many: string };
  },
  ref: ForwardedRef<HTMLDivElement>,
) {
  const range = (a: number, b: number) => (
    <span className={styles.between}>
      <Fig value={a} format={format} />
      <span className={mutedText}>–</span>
      <Fig value={b} format={format} />
    </span>
  );
  const rows: TooltipRow[] = [
    { label: "Median", color: colour, value: <Fig value={summary.median} format={format} /> },
    { label: "Middle half", color: colour, muted: true, value: range(summary.q1, summary.q3) },
  ];
  return (
    <ChartTooltip
      ref={ref}
      title={`${title} · ${formatValue(summary.n, { kind: "number" })} ${summary.n === 1 ? unit.one : unit.many}`}
      rows={rows}
      footer={
        <span className={`${styles.reading} ${roles.caption}`}>
          <span>
            At <Fig value={at} format={format} className={roles.caption} />
          </span>
          <span />
          <span className={mutedText}>At or below</span>
          <Fig value={reading.share} format={{ kind: "percent", decimals: 0 }} />
          <span className={mutedText}>Per {perText}</span>
          <Fig value={reading.per} format={{ kind: "percent", decimals: 1 }} />
        </span>
      }
    />
  );
});
