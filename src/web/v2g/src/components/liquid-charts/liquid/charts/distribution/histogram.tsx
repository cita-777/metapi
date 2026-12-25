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

import { useChartWords } from "@/components/liquid-charts/liquid/core/chart-words";
import {
  ChartFrame,
  ChartState,
  ChartTooltip,
  cssToRgb,
  formatValue,
  Gridlines,
  LitGap,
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
  type Insets,
  type LabelMode,
  type Rgb,
  type StyleSpec,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  binHeights,
  binLabelPriorities,
  DENSITY,
  dodgeLabels,
  edgeDecimals,
  edgeLabels,
  histogramGeometry,
  histogramHeightDomain,
  histogramModel,
  referenceName,
  referenceValue,
  type DistributionDensity,
  type DistributionFormat,
  type DistributionReference,
  type HistogramCompare,
  type HistogramGeometry,
  type HistogramMeasure,
  type HistogramModel,
} from "./layout";
import {
  forwardRef,
  useMemo,
  useRef,
  type CSSProperties,
  type ForwardedRef,
  type ReactNode,
} from "react";
import { binnedShareBelow, shareAtOrBelow, type Bin } from "./stats";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./distribution.css";
import { BarLayer, Fig, plain } from "./parts";

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-distribution-");

export type HistogramProps = {
  /** Raw values (binned here) or bins you have already counted. */
  data: readonly number[] | readonly Bin[];
  /** Colours and names; colours come only from here. */
  config: ChartConfig;
  /** The config key for `data`. Default: the first key. */
  series?: string;
  /** A second distribution on the same bins (last week, before a change). */
  compare?: readonly number[] | readonly Bin[];
  /** The config key naming `compare`. Default: the second key. */
  compareKey?: string;
  /** `ghost`: the comparison in smoked graphite beside each bin (default); `pair`: both tinted. */
  compareMode?: HistogramCompare;
  /** About how many bins for raw values (Freedman–Diaconis when omitted, clamped to 6–48). */
  bins?: number;
  /** Explicit bin edges for raw values. */
  thresholds?: readonly number[];
  /** A value range the bins must cover. */
  domain?: readonly [number, number];
  /** Bar heights as counts, or as each distribution's share (best for comparing unequal sizes). */
  measure?: HistogramMeasure;
  /** A limit (an SLA, a budget): bins beyond it are etched, and the bin grid aligns to it. */
  limit?: { value: number; label?: string };
  /** Quantiles, the mean or values to mark. Each glows in a gap in the glass, and is named on
   * the axis. */
  references?: readonly DistributionReference[];
  /** What is counted, for the tooltip and screen readers. */
  unit?: { one: string; many: string };
  /** The format of the values along the axis ("ms"). */
  format?: DistributionFormat;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: DistributionDensity;
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  labels?: LabelMode;
  tooltip?: boolean;
  /** Forces glass or flat; otherwise the style rules decide. */
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  replay?: number;
  /** The chart's accessible name. */
  label: string;
  /** One sentence for the focused bin, read aloud. */
  describe?: (index: number) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.56, 0.56];
const GAP = 2;

/**
 * A histogram of glass bins: raw values binned on round edges (or bins you counted), the bins
 * touching with a hairline gap, and an axis whose figures sit on bin edges. Quantiles and the mean
 * glow in a gap in the glass at their exact value (splitting a bin there) and are named on the
 * axis; bins past a limit are etched; a second distribution sits beside each bin in graphite.
 */
export function Histogram({
  data,
  config,
  series,
  compare,
  compareKey,
  compareMode = "ghost",
  bins,
  thresholds,
  domain,
  measure = "count",
  limit,
  references = [],
  unit = { one: "value", many: "values" },
  format = { kind: "number" },
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  material,
  loading = false,
  empty,
  error,
  replay = 0,
  label,
  describe,
  className,
}: HistogramProps) {
  const words = useChartWords();
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);
  const keys = Object.keys(config);
  const liveKey = series ?? keys[0] ?? "value";
  const ghostKey = compareKey ?? keys.find((key) => key !== liveKey) ?? "compare";
  const model = useMemo(
    () =>
      histogramModel({
        data,
        compare: compare ?? null,
        bins,
        thresholds,
        align: limit?.value,
        domain,
      }),
    [data, compare, bins, thresholds, limit?.value, domain],
  );
  const frameHeight = height ?? DENSITY[density].height;
  const count = model.bins.length;
  const ghostMode: HistogramCompare | null = model.compare ? compareMode : null;
  const refValues = references.map((ref) => referenceValue(model, ref));
  const heightDomain = histogramHeightDomain(model, measure, DENSITY[density].ticks);
  const ticks = valueTicks(heightDomain, DENSITY[density].ticks);
  const heightFormat: DistributionFormat =
    measure === "share" ? { kind: "percent", decimals: 0 } : { kind: "number" };
  const formatTick = tickFormatter(
    measure === "share" ? { kind: "percent" } : { kind: "number" },
    heightDomain,
  );
  const hasMarkers = references.length > 0 || !!limit;
  const insets: Insets = {
    left: Math.max(26, ...ticks.map((t) => textWidth(formatTick(t), TYPE.micro) + 12)),
    right: 10,
    top: labels === "none" ? 8 : 22,
    bottom: (density === "tile" ? 20 : 24) + (hasMarkers ? 26 : 0),
  };
  const liveColour = seriesColour(config, liveKey, theme);
  const ghostColour = seriesColour(config, ghostKey, theme);
  const liveTint = cssToRgb(liveColour) ?? FALLBACK;
  const ghostTint = cssToRgb(ghostColour) ?? FALLBACK;
  const live = binHeights(model.bins, model.total, measure);
  const geometryFor = (width: number, h: number) =>
    histogramGeometry(model, {
      width,
      height: h,
      insets,
      measure,
      compare: ghostMode,
      limit: limit?.value ?? null,
      references: refValues,
      gap: GAP,
      heightDomain,
    });
  const pace = stagger(count);

  const layoutMarks = (width: number, h: number): BarMark[] =>
    geometryFor(width, h).bars.map((bar) => ({
      key: bar.key,
      cross: bar.cross,
      base: bar.base,
      thickness: bar.thickness,
      length: bar.length,
      direction: "up",
      tint: bar.role === "compare" && ghostMode === "pair" ? ghostTint : liveTint,
      lit:
        bar.role === "compare" && ghostMode !== "pair"
          ? 0
          : active === null || active === bar.bin
            ? 1
            : 0,
      pattern: bar.pattern || undefined,
      delay: bar.bin * pace + (bar.role === "compare" ? 0 : 0.04),
    }));

  const onFrame = (frames: BarFrame[], width: number, h: number) => {
    const g = geometryFor(width, h);
    // Each bin's top: its tallest piece as drawn now.
    const tops = new Array<number>(count).fill(g.plot.bottom);
    for (const frame of frames) {
      const bin = Number(frame.key.split("-")[1]);
      tops[bin] = Math.min(tops[bin], frame.base - frame.current * frame.fill);
    }
    const priorities = active !== null ? live.map(() => 0) : binLabelPriorities(live, labels);
    valueLabels.place(
      model.bins.map((bin, i) => ({
        id: `b${i}`,
        x: (g.x(bin.from) + g.x(bin.to)) / 2,
        y: tops[i],
        side: "above" as const,
        offset: 6,
        flip: false,
        priority: live[i] > 0 ? priorities[i] : 0,
      })),
      { bounds: { left: g.plot.left - 6, top: 0, right: width, bottom: g.plot.bottom } },
    );
    if (tip.current && active !== null && active < count) {
      const bin = model.bins[active];
      placeTooltip(
        tip.current,
        { left: g.x(bin.from), right: g.x(bin.to), top: tops[active], bottom: g.plot.bottom },
        { left: Math.max(4, insets.left - 8), top: 4, right: width - 4, bottom: h - insets.bottom },
      );
    }
  };

  /* ——— States ——— */
  if (error || loading || !count || !model.total) {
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
          message={kind === "error" ? (error === true ? undefined : error) : empty}
          bars={density === "tile" ? 7 : 10}
        />
      </ChartFrame>
    );
  }

  /* ——— Reading aloud and the data table ——— */
  // Bin edges are written exactly: each with the decimals it needs (0–0.25 s, 200–250 ms).
  const valueText = (v: number) =>
    formatValue(v, { ...format, decimals: edgeDecimals([v], 4), unit: undefined, signed: false });
  const withUnit = (text: string) => (format.unit ? `${text} ${format.unit}` : text);
  const range = (i: number) => {
    const bin = model.bins[i];
    return withUnit(`${valueText(bin.from)}–${valueText(bin.to)}`);
  };
  const below = (x: number) =>
    model.sorted ? shareAtOrBelow(model.sorted, x) : binnedShareBelow(model.bins, x);
  const countText = (n: number) =>
    `${formatValue(n, { kind: "number", decimals: Number.isInteger(n) ? 0 : 1 })} ${n === 1 ? unit.one : unit.many}`;
  const liveName = plain(config[liveKey]?.label, liveKey);
  const ghostName = plain(config[ghostKey]?.label, ghostKey);
  const describeBin = (i: number) => {
    const bin = model.bins[i];
    const share = model.total ? bin.count / model.total : 0;
    const parts = [
      `${countText(bin.count)}, ${formatValue(share, { kind: "percent", decimals: 1 })} of all`,
    ];
    if (model.compare) parts.push(`${ghostName} ${countText(model.compare[i].count)}`);
    const beyond = limit && bin.from >= limit.value;
    return `${range(i)}${beyond ? ` (over the ${limit.label ?? "limit"})` : ""}: ${parts.join("; ")}. ${formatValue(below(bin.to), { kind: "percent", decimals: 0 })} at or under ${withUnit(valueText(bin.to))}.`;
  };
  const columns = [
    words.range,
    liveName,
    words.share,
    ...(model.compare ? [ghostName, `${ghostName} ${words.share.toLowerCase()}`] : []),
  ];
  const tableRows = model.bins.map((bin, i) => [
    range(i),
    formatValue(bin.count, { kind: "number", decimals: Number.isInteger(bin.count) ? 0 : 1 }),
    formatValue(model.total ? bin.count / model.total : 0, { kind: "percent", decimals: 1 }),
    ...(model.compare
      ? [
          formatValue(model.compare[i].count, { kind: "number" }),
          formatValue(model.compareTotal ? model.compare[i].count / model.compareTotal : 0, {
            kind: "percent",
            decimals: 1,
          }),
        ]
      : []),
  ]);

  const spec: StyleSpec = {
    geometry: "cartesian",
    marks: ["solid"],
    axis: "continuous",
    measure: "amount",
    series: model.compare ? 2 : 1,
    markCount: count * (model.compare ? 2 : 1) + references.length,
    density,
  };

  return (
    <ChartFrame
      credit={<LiquidCredit />}
      theme={theme}
      height={frameHeight}
      insets={insets}
      count={count}
      active={active}
      onActiveChange={setActive}
      pick={(x, _y, size) => geometryFor(size.width, size.height).binAt(x)}
      label={label}
      describe={describe ?? describeBin}
      table={{ caption: label, columns, rows: tableRows }}
      className={`${styles.frame} ${className ?? ""}`}
    >
      <Gridlines
        values={ticks}
        position={(v) => valueToY(v, heightDomain, insets, frameHeight)}
        format={formatTick}
      />
      <BarLayer
        theme={theme}
        replay={replay}
        spec={spec}
        material={material}
        smallestFor={(width, h) => geometryFor(width, h).thinnest}
        layout={layoutMarks}
        onFrame={onFrame}
      />
      <Gaps key={`gaps-${replay}`} geometryFor={geometryFor} colour={liveColour} />
      <BinAxis
        model={model}
        geometryFor={geometryFor}
        format={format}
        references={references.map((ref, i) => ({
          name: referenceName(ref),
          value: refValues[i],
          tone: "reference" as const,
        }))}
        limit={
          limit
            ? { name: limit.label ?? "Limit", value: limit.value, tone: "limit" as const }
            : null
        }
        colour={liveColour}
        replay={replay}
      />
      {model.bins.map((bin, i) => (
        <ValueLabel key={`b${i}`} ref={valueLabels.ref(`b${i}`)} active={active === i}>
          <Fig
            value={measure === "share" ? live[i] : bin.count}
            format={heightFormat}
            className={`${roles.figureS} ${roles.lift}`}
          />
        </ValueLabel>
      ))}
      {tooltip && active !== null && active < count && (
        <HistogramTip
          ref={tip}
          model={model}
          index={active}
          title={range(active)}
          liveName={config[liveKey]?.label ?? liveKey}
          ghostName={config[ghostKey]?.label ?? ghostKey}
          liveColour={liveColour}
          ghostColour={ghostMode === "pair" ? ghostColour : "var(--chart-ink-3)"}
          below={below}
          valueText={valueText}
          format={format}
          unit={unit}
          limit={limit && model.bins[active].from >= limit.value ? limit : null}
        />
      )}
    </ChartFrame>
  );
}

/** A value on the height axis → frame y, before the frame has measured itself (it only needs the
 * height, which the frame is given). */
const valueToY = (
  value: number,
  domain: readonly [number, number],
  insets: Insets,
  height: number,
) => {
  const top = insets.top,
    bottom = height - insets.bottom;
  return bottom - ((value - domain[0]) / (domain[1] - domain[0] || 1)) * (bottom - top);
};

/* ——— The gaps that glow at each reference ——— */

function Gaps({
  geometryFor,
  colour,
}: {
  geometryFor: (width: number, height: number) => HistogramGeometry;
  colour: string;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  const tallestAt = (bins: (number | null)[]) =>
    Math.max(
      0,
      ...g.bars
        .filter((bar) => bins.includes(bar.bin) && bar.role === "live")
        .map((bar) => bar.length),
    );
  return (
    <>
      {g.gaps.map((gap) => {
        const length = tallestAt([gap.left, gap.right]);
        if (length < 2) return null;
        return (
          <span key={gap.reference} className={styles.gap}>
            <LitGap x={gap.x} top={g.plot.bottom - length} height={length} colour={colour} />
          </span>
        );
      })}
    </>
  );
}

/* ——— The axis: a tick at every edge, figures on round ones, references named under them ——— */

type AxisMarker = { name: string; value: number; tone: "reference" | "limit" };

function BinAxis({
  model,
  geometryFor,
  format,
  references,
  limit,
  colour,
  replay,
}: {
  model: HistogramModel;
  geometryFor: (width: number, height: number) => HistogramGeometry;
  format: DistributionFormat;
  references: readonly AxisMarker[];
  limit: AxisMarker | null;
  colour: string;
  replay: number;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = geometryFor(size.width, size.height);
  // Edge figures take only the decimals they need (0, 1, 2 s rather than 0.0, 1.0, 2.0 s).
  const places = edgeDecimals(model.edges, format.decimals ?? 0);
  const plain = (v: number) =>
    formatValue(v, { ...format, decimals: places, unit: undefined, signed: false });
  const markers = [...references, ...(limit ? [limit] : [])].filter(
    (m) => Number.isFinite(m.value) && m.value >= model.domain[0] && m.value <= model.domain[1],
  );
  const markerText = (m: AxisMarker) =>
    `${m.name} ${formatValue(m.value, { ...format, signed: false })}`;
  const widths = markers.map((m) => textWidth(markerText(m), TYPE.micro) + 18);
  const lefts = dodgeLabels(
    markers.map((m, i) => ({ x: g.x(m.value), width: widths[i] })),
    [0, size.width],
  );
  // Figures on round edges, at most about a dozen across the plot.
  const labelled = edgeLabels(
    model.edges,
    g.x,
    (v) => textWidth(plain(v), TYPE.micro),
    Math.max(18, (g.plot.right - g.plot.left) / 12 - 28),
  );
  const shownPlaces = edgeDecimals(
    model.edges.filter((_, i) => labelled[i]),
    format.decimals ?? 0,
  );
  const label = (v: number) =>
    formatValue(v, { ...format, decimals: shownPlaces, unit: undefined, signed: false });
  // The last labelled edge carries the unit.
  const lastLabelled = labelled.lastIndexOf(true);
  const many = model.edges.length > 90;
  const labelRow = g.plot.bottom + 9;
  return (
    <div className={styles.axis} aria-hidden="true">
      {model.edges.map((edge, i) => {
        const at = g.x(edge);
        if (many && !labelled[i]) return null;
        const text = label(edge) + (i === lastLabelled && format.unit ? ` ${format.unit}` : "");
        const half = textWidth(text, TYPE.micro) / 2 + 4;
        const blocked = markers.some((m) => Math.abs(g.x(m.value) - at) < half + 2);
        return (
          <span
            key={i}
            className={styles.edgeTick}
            data-labelled={labelled[i]}
            style={{ left: at, top: g.plot.bottom + 1 }}
          >
            {labelled[i] && !blocked && (
              <span className={`${styles.edgeLabel} ${roles.micro}`}>{text}</span>
            )}
          </span>
        );
      })}
      {markers.map((m, i) => {
        const at = g.x(m.value);
        const tint = m.tone === "limit" ? "var(--chart-loss)" : colour;
        return (
          <span
            key={`${replay}-${i}`}
            className={styles.marker}
            style={{ left: at, top: g.plot.bottom + 1, "--tint": tint } as CSSProperties}
          >
            <span className={styles.markerStem} style={{ height: labelRow + 18 - g.plot.bottom }} />
            <span
              className={`${styles.markerLabel} ${roles.micro}`}
              data-tone={m.tone}
              style={{ left: lefts[i] - at, top: labelRow + 16 - g.plot.bottom }}
            >
              <span className={styles.markerName}>{m.name}</span>
              <Fig value={m.value} format={{ ...format, signed: false }} className={roles.micro} />
            </span>
          </span>
        );
      })}
    </div>
  );
}

/* ——— Tooltip ——— */

const HistogramTip = forwardRef(function HistogramTip(
  {
    model,
    index,
    title,
    liveName,
    ghostName,
    liveColour,
    ghostColour,
    below,
    valueText,
    format,
    unit,
    limit,
  }: {
    model: HistogramModel;
    index: number;
    title: string;
    liveName: ReactNode;
    ghostName: ReactNode;
    liveColour: string;
    ghostColour: string;
    below: (x: number) => number;
    valueText: (v: number) => string;
    format: DistributionFormat;
    unit: { one: string; many: string };
    limit: { value: number; label?: string } | null;
  },
  ref: ForwardedRef<HTMLDivElement>,
) {
  const words = useChartWords();
  const bin = model.bins[index];
  const share = model.total ? bin.count / model.total : 0;
  const pair = (n: number, s: number, muted = false) => (
    <span className={styles.tipValue}>
      <Fig
        value={s}
        format={{ kind: "percent", decimals: s < 0.1 ? 1 : 0 }}
        className={`${roles.micro} ${mutedText}`}
      />
      <Fig
        value={n}
        format={{ kind: "number", decimals: Number.isInteger(n) ? 0 : 1 }}
        className={`${roles.figureS} ${muted ? mutedText : ""}`}
      />
    </span>
  );
  const rows: TooltipRow[] = [
    { label: liveName, color: liveColour, value: pair(bin.count, share) },
  ];
  const ghost = model.compare?.[index];
  if (ghost && model.compare) {
    const ghostShare = model.compareTotal ? ghost.count / model.compareTotal : 0;
    rows.push({
      label: ghostName,
      color: ghostColour,
      muted: true,
      value: pair(ghost.count, ghostShare, true),
    });
  }
  const atOrUnder = below(bin.to);
  return (
    <ChartTooltip
      ref={ref}
      title={title}
      rows={rows}
      footer={
        <>
          <TooltipFoot>
            {formatValue(atOrUnder, {
              kind: "percent",
              decimals: atOrUnder > 0.99 && atOrUnder < 1 ? 1 : 0,
            })}{" "}
            {words.atOrUnder(unit.many, `${valueText(bin.to)}${format.unit ? ` ${format.unit}` : ""}`)}
          </TooltipFoot>
          {limit && (
            <span
              className={`${styles.note} ${roles.caption}`}
              style={{ "--tint": liveColour } as CSSProperties}
            >
              <span className={styles.etch} aria-hidden="true" />
              {words.over(limit.label ?? "limit")}
            </span>
          )}
        </>
      }
    />
  );
});
