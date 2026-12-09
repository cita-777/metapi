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
  cssToRgb,
  eventLanes,
  FocusMarker,
  formatValue,
  linear,
  mutedText,
  noop,
  plotRect,
  seriesColour,
  textWidth,
  tickFormatter,
  TooltipFoot,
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
  stopsFor,
  type DensityModel,
  type DistributionDensity,
  type DistributionFormat,
} from "./layout";
import {
  forwardRef,
  useMemo,
  useRef,
  type CSSProperties,
  type ForwardedRef,
  type ReactNode,
} from "react";
import { quantileSorted, shareAtOrBelow, type Bandwidth, type Bounds } from "./stats";
import { Fig, LiquidLayer, moveMarker, placeAt, plain, XValueAxis } from "./parts";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import type { LiquidFrame, LiquidShape } from "./liquid-shapes";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./distribution.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-distribution-");

export type DensityProps = {
  /** Raw values per group, keyed by config key (one to three groups). */
  data: Readonly<Record<string, readonly number[]>>;
  /** Colours and names; colours come only from here. */
  config: ChartConfig;
  /** Which groups to draw, back to front. Default: the config's keys that have data. */
  series?: readonly string[];
  /** The kernel's bandwidth in value units, or a rule (Silverman's by default, per group). */
  bandwidth?: Bandwidth;
  /** Hard limits the values can't pass (durations start at 0); the density reflects at them. */
  bounds?: Bounds;
  domain?: readonly [number, number];
  /** A tick under the axis for every value (sampled past 600). */
  rug?: boolean;
  /** Shade between two quantiles (the middle half by default); the rest of the body is quieter. */
  shade?: boolean | readonly [number, number];
  /** Each group's median as a quiet dashed line, named above the plot. Default true. */
  medians?: boolean;
  unit?: { one: string; many: string };
  format?: DistributionFormat;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: DistributionDensity;
  /** The reading position: an index into the evenly spaced stops along the axis. */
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

/**
 * Kernel density curves poured in liquid: one to three groups overlapping on one value axis, each
 * with an edge of light, mixing as light on dark cards and as ink on light ones. Medians are quiet
 * dashed lines; a rug and quantile shading are optional. The pointer (or the arrow keys) reads every
 * group at a value: how much of each lies at or below it, and how dense it is there.
 */
export function Density({
  data,
  config,
  series,
  bandwidth = "silverman",
  bounds = {},
  domain,
  rug = false,
  shade = false,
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
}: DensityProps) {
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const tip = useRef<HTMLDivElement>(null);
  const markers = useRef<(HTMLSpanElement | null)[]>([]);
  const keys = useMemo(
    () => (series ?? Object.keys(config).filter((key) => data[key]?.length)).slice(0, 3),
    [series, config, data],
  );
  const groups = useMemo(() => keys.map((key) => data[key] ?? []), [keys, data]);
  const ticksWanted = DENSITY[density].ticks + 1;
  const model = useMemo(
    () => densityModel(groups, { bandwidth, bounds, domain, tickCount: ticksWanted, steps: 160 }),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [groups, bandwidth, bounds.min, bounds.max, domain, ticksWanted],
  );
  const stops = useMemo(() => stopsFor(model.domain, 60), [model.domain]);
  const frameHeight = height ?? DENSITY[density].height;
  const ticks = axisTicks(model.domain, ticksWanted + 1);
  const formatTick = tickFormatter(format, model.domain);
  const names = keys.map((key) => config[key]?.label ?? key);
  const colours = keys.map((key) => seriesColour(config, key, theme));
  const tints = colours.map((c) => cssToRgb(c) ?? FALLBACK);
  const quantiles: readonly [number, number] | null =
    shade === true ? [0.25, 0.75] : shade ? shade : null;
  const medianValues = model.sorted.map((s) => quantileSorted(s, 0.5));
  const insets: Insets = {
    left: 12,
    right: 14,
    top: medians ? (keys.length > 1 ? 50 : 28) : 10,
    bottom: (density === "tile" ? 22 : 26) + (rug ? 10 : 0),
  };
  const geometryFor = (width: number, h: number) => {
    const plot = plotRect({ width, height: h }, insets);
    const x = linear(model.domain, [plot.left, plot.right]);
    const scale = model.peak > 0 ? ((plot.bottom - plot.top) * 0.94) / model.peak : 0;
    return { plot, x, scale };
  };
  const at = active !== null && active < stops.length ? stops[active] : null;

  const shapes = (width: number, h: number): LiquidShape[] => {
    const g = geometryFor(width, h);
    return model.curves.map((curve, k) => ({
      key: keys[k],
      axis: "x",
      from: g.x(model.grid[0]),
      to: g.x(model.grid[model.grid.length - 1]),
      base: g.plot.bottom,
      values: curve,
      scale: g.scale,
      tint: tints[k],
      focus: at !== null ? g.x(at) : null,
      delay: k * 0.2,
      edge: "light",
      shade:
        quantiles && model.sorted[k].length
          ? {
              from: g.x(quantileSorted(model.sorted[k], quantiles[0])),
              to: g.x(quantileSorted(model.sorted[k], quantiles[1])),
            }
          : null,
    }));
  };

  const onFrame = (f: LiquidFrame) => {
    const g = geometryFor(f.width, f.height);
    let highest = g.plot.bottom;
    keys.forEach((key, k) => {
      const shape = f.shapes.get(key);
      const node = markers.current[k];
      if (!shape || at === null) return moveMarker(node, null);
      const x = g.x(at);
      const h = shape.heightAt(x);
      highest = Math.min(highest, g.plot.bottom - h);
      moveMarker(node, h > 1 && x <= shape.reached + 0.5 ? { x, y: g.plot.bottom - h } : null);
    });
    const card = tip.current;
    if (card && at !== null) {
      const x = g.x(at);
      const w = card.offsetWidth,
        hh = card.offsetHeight;
      // Beside the reading, never over it: right of it when there is room, else left; level with
      // the plot's top unless the curves there reach higher than the card would sit.
      let left = x + 16;
      if (left + w > f.width - 4) left = x - 16 - w;
      left = Math.max(4, Math.min(f.width - 4 - w, left));
      const top = Math.max(4, Math.min(g.plot.bottom - hh - 4, g.plot.top));
      placeAt(card, left, top);
    }
  };

  /* ——— States ——— */
  const nothing = !groups.some((g) => g.some(Number.isFinite));
  if (error || loading || nothing) {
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
  const readingAt = (k: number, v: number) => ({
    share: shareAtOrBelow(model.sorted[k], v),
    per: densityAt(model, model.curves[k], v) * perStep,
  });
  const describeStop = (i: number) => {
    const v = stops[i];
    const parts = keys.map((key, k) => {
      const r = readingAt(k, v);
      return `${plain(names[k], key)} ${formatValue(r.share, { kind: "percent" })} at or below`;
    });
    return `At ${text(v)}: ${parts.join(", ")}.`;
  };
  const columns = ["Group", "Count", "Q1", "Median", "Q3", "Bandwidth"];
  const tableRows = keys.map((key, k) => {
    const s = model.summaries[k];
    return [
      plain(names[k], key),
      String(s?.n ?? 0),
      s ? text(s.q1) : "",
      s ? text(s.median) : "",
      s ? text(s.q3) : "",
      formatValue(model.bandwidths[k], { ...format, decimals: Math.max(1, format.decimals ?? 0) }),
    ];
  });

  return (
    <ChartFrame
      credit={<LiquidCredit />}
      theme={theme}
      height={frameHeight}
      insets={insets}
      count={stops.length}
      active={active}
      onActiveChange={setActive}
      pick={(x, _y, size) => {
        const g = geometryFor(size.width, size.height);
        if (x < g.plot.left - 12 || x > g.plot.right + 12) return null;
        return nearestStop(stops, g.x.invert(x));
      }}
      label={label}
      describe={describe ?? describeStop}
      table={{ caption: label, columns, rows: tableRows }}
      className={`${styles.frame} ${className ?? ""}`}
    >
      <XValueAxis
        ticks={ticks}
        domain={model.domain}
        insets={insets}
        format={formatTick}
        active={
          at !== null ? { value: at, label: text(at), tint: colours[colours.length - 1] } : null
        }
      />
      <Floor insets={insets} />
      {medians && (
        <Medians
          key={`m-${replay}`}
          geometryFor={geometryFor}
          values={medianValues}
          colours={colours}
          format={format}
        />
      )}
      <LiquidLayer
        theme={theme}
        replay={replay}
        layout={shapes}
        onFrame={onFrame}
        blend="overlay"
        flat={material === "flat"}
      />
      {rug && <Rug geometryFor={geometryFor} groups={model.sorted} colours={colours} />}
      {keys.map((key, k) => (
        <FocusMarker
          key={key}
          ref={(node) => {
            markers.current[k] = node;
          }}
          colour={colours[k]}
          visible={false}
        />
      ))}
      {tooltip && at !== null && (
        <DensityTip
          ref={tip}
          at={at}
          keys={keys}
          names={names}
          colours={colours}
          readings={keys.map((_, k) => readingAt(k, at))}
          perText={perText}
          format={format}
          unit={unit}
        />
      )}
    </ChartFrame>
  );
}

type DensityGeometry = {
  plot: { left: number; right: number; top: number; bottom: number };
  x: (v: number) => number;
};

function Floor({ insets }: { insets: Insets }) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const plot = plotRect(size, insets);
  return (
    <span
      className={styles.floor}
      style={{ left: plot.left, width: plot.right - plot.left, top: plot.bottom }}
      aria-hidden="true"
    />
  );
}

/** Each group's median: a quiet dashed line, named above the plot in lanes so names never collide. */
function Medians({
  geometryFor,
  values,
  colours,
  format,
}: {
  geometryFor: (width: number, height: number) => DensityGeometry;
  values: readonly number[];
  colours: readonly string[];
  format: DistributionFormat;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const labels = values.map((v) => `Median ${formatValue(v, format)}`);
  const xs = values.map((v) => g.x(v));
  const order = xs.map((x, i) => ({ x, i })).sort((a, b) => a.x - b.x);
  const lanes = eventLanes(
    order.map(({ x, i }) => ({ x, label: labels[i] })),
    { lanes: 2, gap: 8, size: TYPE.micro },
  );
  const laneOf = new Array<number>(values.length).fill(0);
  order.forEach(({ i }, k) => (laneOf[i] = lanes[k] ?? 1));
  return (
    <>
      {values.map((v, i) =>
        Number.isFinite(v) ? (
          <span
            key={i}
            className={styles.medianLine}
            style={
              {
                left: Math.round(xs[i]) + 0.5,
                top: g.plot.top - 4 - laneOf[i] * 22,
                height: g.plot.bottom - g.plot.top + 4 + laneOf[i] * 22,
                "--tint": colours[i],
              } as CSSProperties
            }
            aria-hidden="true"
          >
            <span
              className={`${styles.medianLabel} ${roles.micro}`}
              style={{
                top: -20,
                left: Math.max(
                  textWidth(labels[i], TYPE.micro) / 2 + 9 - xs[i],
                  Math.min(0, size.width - xs[i] - textWidth(labels[i], TYPE.micro) / 2 - 9),
                ),
              }}
            >
              <span className={mutedText}>Median</span>
              <Fig value={v} format={format} className={roles.micro} />
            </span>
          </span>
        ) : null,
      )}
    </>
  );
}

/** A tick under the axis per value, in its group's colour (a deterministic sample past 600). */
function Rug({
  geometryFor,
  groups,
  colours,
}: {
  geometryFor: (width: number, height: number) => DensityGeometry;
  groups: readonly (readonly number[])[];
  colours: readonly string[];
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  return (
    <svg className={styles.svg} aria-hidden="true">
      {groups.map((values, k) => {
        const every = Math.max(1, Math.ceil(values.length / 600));
        const y = g.plot.bottom + 3 + k * 3;
        let d = "";
        for (let i = 0; i < values.length; i += every) {
          const x = Math.round(g.x(values[i])) + 0.5;
          d += `M${x} ${y}v5`;
        }
        return (
          <path
            key={k}
            d={d}
            className={styles.rug}
            style={{ stroke: colours[k], opacity: 0.35 / Math.max(1, groups.length - 1) + 0.15 }}
          />
        );
      })}
    </svg>
  );
}

const DensityTip = forwardRef(function DensityTip(
  {
    at,
    keys,
    names,
    colours,
    readings,
    perText,
    format,
    unit,
  }: {
    at: number;
    keys: readonly string[];
    names: readonly ReactNode[];
    colours: readonly string[];
    readings: readonly { share: number; per: number }[];
    perText: string;
    format: DistributionFormat;
    unit: { one: string; many: string };
  },
  ref: ForwardedRef<HTMLDivElement>,
) {
  const rows: TooltipRow[] = keys.map((key, k) => ({
    label: names[k],
    color: colours[k],
    value: (
      <span className={styles.tipValue}>
        <Fig
          value={readings[k].per}
          format={{ kind: "percent", decimals: 1, unit: `/${perText}` }}
          className={`${roles.micro} ${mutedText}`}
        />
        <Fig value={readings[k].share} format={{ kind: "percent", decimals: 0 }} />
      </span>
    ),
  }));
  const gap =
    keys.length === 2 && Number.isFinite(readings[0].share) && Number.isFinite(readings[1].share)
      ? readings[1].share - readings[0].share
      : null;
  return (
    <ChartTooltip
      ref={ref}
      title={
        <>
          {unit.many.charAt(0).toUpperCase() + unit.many.slice(1)} at or under{" "}
          <Fig value={at} format={format} className={roles.caption} />
        </>
      }
      rows={rows}
      footer={
        gap !== null && Math.abs(gap) >= 0.005 ? (
          <TooltipFoot>
            {`${gap < 0 ? "−" : "+"}${Math.abs(gap * 100).toFixed(0)} pts vs `}
            {names[0]}
          </TooltipFoot>
        ) : undefined
      }
    />
  );
});

export type { DensityModel };
