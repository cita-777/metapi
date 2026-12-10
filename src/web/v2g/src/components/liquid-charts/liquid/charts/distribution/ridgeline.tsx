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
  ChartFrame,
  ChartState,
  ChartTooltip,
  cssRgb as css,
  cssToRgb,
  FocusMarker,
  formatValue,
  mixRgb,
  mutedText,
  noop,
  placeTooltip,
  seriesColours,
  textWidth,
  tickFormatter,
  TYPE,
  useActive,
  useChartFrame,
  type ChartConfig,
  type Insets,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  axisTicks,
  DENSITY,
  densityAt,
  densityModel,
  densityStep,
  perLabel,
  nearestStop,
  ridgelineGeometry,
  stopsFor,
  type DensityModel,
  type DistributionDensity,
  type DistributionFormat,
  type RidgelineGeometry,
  type ViolinScale,
} from "./layout";
import {
  forwardRef,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ForwardedRef,
  type ReactNode,
} from "react";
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

type RidgeRow = Record<string, unknown>;

export type RidgelineProps<Row extends RidgeRow> = {
  data: readonly Row[];
  /** Colours: one key whose colours spread across the rows (several make a gradient from the
   * first row to the last), or a key per row through `colorKey`. */
  config: ChartConfig;
  /** The field naming each row. */
  labelKey: keyof Row & string;
  /** The field holding each row's raw values (an array of numbers). */
  valueKey: keyof Row & string;
  /** A field naming each row's config key. Default: the first config key for every row. */
  colorKey?: keyof Row & string;
  rowTitle?: (row: Row, index: number) => string;
  bandwidth?: Bandwidth;
  bounds?: Bounds;
  domain?: readonly [number, number];
  /** How far a row's tallest point rises, in row steps (1 just touches the row above). */
  overlap?: number;
  /** `area`: one density scale for every row (default); `width`: each row fits its own peak. */
  scale?: ViolinScale;
  /** Each row's median as a quiet tick on its baseline. Default true. */
  medians?: boolean;
  unit?: { one: string; many: string };
  format?: DistributionFormat;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: DistributionDensity;
  /** The row in focus (a data index). */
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

/** A colour along a run of stops (0–1), linearly between them. */
function along(stops: readonly Rgb[], t: number): Rgb {
  if (!stops.length) return FALLBACK;
  if (stops.length === 1) return stops[0];
  const s = Math.max(0, Math.min(1, t)) * (stops.length - 1);
  const i = Math.min(stops.length - 2, Math.floor(s));
  return mixRgb(stops[i], stops[i + 1], s - i);
}

/**
 * A ridgeline: many densities sharing one x axis, each poured in liquid on its own baseline and
 * rising a little into the row above. The row in front covers the one behind. Focus lights one row
 * and smokes the rest; Up and Down move between rows, Left and Right read along the axis.
 */
export function Ridgeline<Row extends RidgeRow>({
  data,
  config,
  labelKey,
  valueKey,
  colorKey,
  rowTitle,
  bandwidth = "silverman",
  bounds = {},
  domain,
  overlap = 1.6,
  scale = "area",
  medians = true,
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
}: RidgelineProps<Row>) {
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const [probe, setProbe] = useState<number | null>(null);
  const tip = useRef<HTMLDivElement>(null);
  const marker = useRef<HTMLSpanElement>(null);
  const frameSize = useRef({ width: 0, height: 0 });
  const groups = useMemo(
    () => data.map((row) => (Array.isArray(row[valueKey]) ? (row[valueKey] as number[]) : [])),
    [data, valueKey],
  );
  const ticksWanted = DENSITY[density].ticks + 1;
  const model = useMemo(
    () => densityModel(groups, { bandwidth, bounds, domain, tickCount: ticksWanted, steps: 140 }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [groups, bandwidth, bounds.min, bounds.max, domain, ticksWanted],
  );
  const stops = useMemo(() => stopsFor(model.domain, 60), [model.domain]);
  const count = data.length;
  const frameHeight = height ?? Math.max(DENSITY[density].height, count * 24 + 60);
  const ticks = axisTicks(model.domain, ticksWanted + 1);
  const formatTick = tickFormatter(format, model.domain);
  const names = data.map((row) => String(row[labelKey] ?? ""));
  const title = (i: number) => rowTitle?.(data[i], i) ?? names[i];
  const keys = Object.keys(config);
  const tints = data.map((row, i) => {
    if (colorKey) {
      const key = String(row[colorKey] ?? "");
      return cssToRgb(seriesColours(config, key, theme)[0] ?? "") ?? FALLBACK;
    }
    const run = seriesColours(config, keys[0] ?? "", theme).map((c) => cssToRgb(c) ?? FALLBACK);
    return along(run, count > 1 ? i / (count - 1) : 0);
  });
  const widestName = names.reduce((w, n) => Math.max(w, textWidth(n, TYPE.label)), 0);
  const insets: Insets = { left: Math.min(140, widestName + 16), right: 14, top: 6, bottom: 26 };
  const geometryFor = (width: number, h: number) =>
    ridgelineGeometry(model, { width, height: h, insets, overlap, scale });
  const summary = (i: number) => model.summaries[i];
  const probeValue =
    active === null
      ? null
      : (probe ?? summary(active)?.median ?? model.grid[model.grid.length >> 1]);

  const shapes = (width: number, h: number): LiquidShape[] => {
    const g = geometryFor(width, h);
    return model.curves.map((curve, i) => ({
      key: `r${i}`,
      axis: "x",
      from: g.value(model.grid[0]),
      to: g.value(model.grid[model.grid.length - 1]),
      base: g.baselines[i],
      values: curve,
      scale: g.scales[i],
      tint: tints[i],
      lit: active === null || active === i ? 1 : 0,
      focus: active === i && probeValue !== null ? g.value(probeValue) : null,
      delay: i * 0.05,
      occlude: true,
      baseline: true,
    }));
  };

  const onFrame = (f: LiquidFrame) => {
    frameSize.current = { width: f.width, height: f.height };
    const g = geometryFor(f.width, f.height);
    let point: { x: number; y: number } | null = null;
    const shape = active !== null ? f.shapes.get(`r${active}`) : undefined;
    if (shape && active !== null && probeValue !== null) {
      const x = g.value(probeValue);
      const h = shape.heightAt(x);
      if (h > 0.5) point = { x, y: g.baselines[active] - h };
      if (tip.current) {
        const top = g.baselines[active] - Math.max(h, 6);
        placeTooltip(
          tip.current,
          { left: x - 10, right: x + 10, top, bottom: g.baselines[active] },
          { left: 4, top: 4, right: f.width - 4, bottom: f.height - 4 },
          { prefer: "row" },
        );
      }
    }
    moveMarker(marker.current, point);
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
          shape="line"
          message={kind === "error" ? (error === true ? undefined : error) : empty}
        />
      </ChartFrame>
    );
  }

  /* ——— Reading aloud and the data table ——— */
  const text = (v: number) => formatValue(v, format);
  const perStep = densityStep(model.domain);
  const perText = perLabel(perStep, format);
  const reading = (i: number, v: number) => ({
    share: shareAtOrBelow(model.sorted[i], v),
    per: densityAt(model, model.curves[i], v) * perStep,
  });
  const describeRow = (i: number) => {
    const s = summary(i);
    if (!s) return `${title(i)}: no data.`;
    const v = probeValue ?? s.median;
    const r = reading(i, v);
    return `${title(i)}: median ${text(s.median)}, middle half ${text(s.q1)} to ${text(s.q3)}. At ${text(v)}: ${formatValue(r.share, { kind: "percent" })} at or below.`;
  };
  const columns = ["Row", "Count", "Min", "Median", "Max"];
  const tableRows = data.map((_, i) => {
    const s = summary(i);
    return s
      ? [title(i), String(s.n), text(s.min), text(s.median), text(s.max)]
      : [title(i), "0", "", "", ""];
  });
  const moveProbe = (direction: 1 | -1) => () => {
    if (active === null) return false;
    const from = nearestStop(stops, probeValue ?? stops[0]);
    setProbe(stops[Math.max(0, Math.min(stops.length - 1, from + direction))]);
    return true;
  };

  return (
    <div
      className={styles.keys}
      onKeyDownCapture={axisKeys({ ArrowRight: moveProbe(1), ArrowLeft: moveProbe(-1) })}
    >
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
          if (x < g.plot.left - 12 || x > g.plot.right + 12) return null;
          return g.rowAt(y);
        }}
        onPointer={(point) => {
          if (!point || !frameSize.current.width) return;
          const g = geometryFor(frameSize.current.width, frameSize.current.height);
          setProbe(stops[nearestStop(stops, g.value.invert(point.x))]);
        }}
        label={label}
        describe={describe ?? describeRow}
        table={{ caption: label, columns, rows: tableRows }}
        className={`${styles.frame} ${className ?? ""}`}
      >
        <XValueAxis
          ticks={ticks}
          domain={model.domain}
          insets={insets}
          format={formatTick}
          active={
            active !== null && probeValue !== null
              ? { value: probeValue, label: text(probeValue), tint: css(tints[active]) }
              : null
          }
        />
        <RowNames
          names={names}
          at={(width, height) => {
            const g = geometryFor(width, height);
            return (i) => g.baselines[i] - Math.min(9, g.step * 0.4);
          }}
        />
        <LiquidLayer
          theme={theme}
          replay={replay}
          layout={shapes}
          onFrame={onFrame}
          flat={material === "flat"}
        />
        {medians && (
          <MedianTicks geometryFor={geometryFor} model={model} tints={tints} active={active} />
        )}
        <FocusMarker
          ref={marker}
          colour={active !== null ? css(tints[active]) : css(tints[0] ?? FALLBACK)}
          visible={false}
        />
        {tooltip && active !== null && probeValue !== null && summary(active) && (
          <RidgeTip
            ref={tip}
            title={title(active)}
            colour={css(tints[active])}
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

function MedianTicks({
  geometryFor,
  model,
  tints,
  active,
}: {
  geometryFor: (width: number, height: number) => RidgelineGeometry;
  model: DensityModel;
  tints: readonly Rgb[];
  active: number | null;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  return (
    <>
      {model.summaries.map((s, i) =>
        s ? (
          <span
            key={i}
            className={styles.medianTick}
            style={
              {
                left: g.value(s.median),
                top: g.baselines[i] - 3,
                background: css(tints[i]),
                opacity: active === null || active === i ? 0.9 : 0.25,
              } as CSSProperties
            }
            aria-hidden="true"
          />
        ) : null,
      )}
    </>
  );
}

const RidgeTip = forwardRef(function RidgeTip(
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
  const rows: TooltipRow[] = [
    { label: "Median", color: colour, value: <Fig value={summary.median} format={format} /> },
    {
      label: "Middle half",
      color: colour,
      muted: true,
      value: (
        <span className={styles.between}>
          <Fig value={summary.q1} format={format} />
          <span className={mutedText}>–</span>
          <Fig value={summary.q3} format={format} />
        </span>
      ),
    },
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
