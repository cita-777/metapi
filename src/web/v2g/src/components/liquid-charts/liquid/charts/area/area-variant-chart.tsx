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
  areaMeasure,
  areaModel,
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
  tickFormatter,
  timeTickFormat,
  timeTitleFormat,
  timeValue,
  TYPE,
  valueTicks,
  xPositions,
  type AreaMode,
  type AreaRow,
} from "./layout";
import {
  ChartFrame,
  ChartState,
  cssToRgb,
  Figure,
  FocusMarker,
  LIFT,
  noop,
  plotRect,
  resolveStyle,
  seriesColours,
  textWidth,
  useActive,
  useValueLabels,
  ValueLabel,
  type Insets,
  type Rect,
  type Rgb,
  type ValueLabelRequest,
} from "@/components/liquid-charts/liquid/core";
import {
  AreaTooltipCard,
  Marks,
  moveMarker,
  place,
  plain,
  ValueAxis,
  valueToY,
  warnOnce,
  XAxis,
} from "./parts";
import {
  useLiquidLayers,
  LAYERS_PER_CANVAS,
  type LayersFrame,
  type LayersScene,
} from "./use-liquid-layers";
import { streamLabelSpot, streamModel, thresholdDomain } from "./variants";
import { Fragment, useEffect, useId, useRef, type RefObject } from "react";
import type { AreaChartProps, AreaReference } from "./area-chart";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./area-chart.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-area-chart-");

const FALLBACK: Rgb = [0.56, 0.56, 0.56];
const WHITE: Rgb = [1, 1, 1];

/**
 * `AreaChart`'s two Wave 3 shapes, on the same frame, axes, labels, tooltip and keyboard:
 * - **Stream** (`stack="stream"`): any number of layers poured about a moving baseline, centred,
 *   ordered inside out, each layer named inside its widest stretch. The thickness is the value,
 *   so there is no value axis; the tooltip reads every layer and the total.
 * - **Threshold** (`threshold`): one series filled from a threshold, above it in one colour and
 *   below it in another, the split exactly at the crossing, with the threshold as a quiet line.
 *   A rate (`measure`) draws as a light line in the two colours instead.
 * Without WebGL, or with `material="flat"`, both draw flat.
 */
export function AreaVariantChart<Row extends AreaRow>({
  data,
  onLayersFrame,
  config,
  xKey,
  xType,
  xLabel,
  xTitle,
  series,
  streamOffset = "wiggle",
  threshold,
  references = [],
  events = [],
  measure,
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  format = { kind: "number" },
  tickFormat,
  domain: domainProp,
  insets: insetOverrides,
  material,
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
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);
  const marker = useRef<HTMLSpanElement>(null);
  const plotRef = useRef<HTMLDivElement>(null);
  const names = useRef(new Map<string, HTMLSpanElement>());

  const kind: "stream" | "threshold" = threshold ? "threshold" : "stream";
  const frameHeight = height ?? DENSITY[density].height;
  const keys: readonly string[] =
    series ??
    Object.keys(config).filter(
      (key) => key !== xKey && key !== threshold?.above && key !== threshold?.below,
    );
  const drawn = kind === "threshold" ? keys.slice(0, 1) : keys;
  const values = seriesValues(data, drawn);
  const count = data.length;
  const timed = (xType ?? (data[0]?.[xKey] instanceof Date ? "time" : "category")) === "time";
  const times = timed ? data.map((row) => timeValue(row[xKey])) : null;
  const span = times && count > 1 ? Math.abs(times[count - 1] - times[0]) : 0;
  const seriesName = (key: string) => config[key]?.label ?? key;
  const ticksWanted = DENSITY[density].ticks;

  /* ——— The model: a stream, or one series against a threshold ——— */
  const stream = kind === "stream" ? streamModel(values, { offset: streamOffset }) : null;
  const order = stream ? stream.order : [0];
  const stacked = order.map((k) => drawn[k]);
  const measured = areaMeasure({ measure, format });
  // A stream is many layers by design, so the style rules' stacked-layer limit does not apply.
  const streamStyle = stream
    ? resolveStyle({
        geometry: "cartesian",
        marks: ["area"],
        axis: "continuous",
        measure: measured,
        zeroBaseline: true,
        series: drawn.length,
        stacked: true,
        stream: true,
        density,
        material: material ? { area: material } : undefined,
      })
    : null;
  const mode: AreaMode = streamStyle
    ? streamStyle.materials.area === "liquid"
      ? "liquid"
      : "flat"
    : material === "flat"
      ? "flat"
      : measured === "rate"
        ? "line"
        : "liquid";
  const referenceValues = references.flatMap((r) => ("value" in r ? [r.value] : [r.from, r.to]));
  const domain: [number, number] = stream
    ? stream.domain
    : domainProp
      ? [domainProp[0], domainProp[1]]
      : thresholdDomain(values[0] ?? [], threshold!.value, {
          count: ticksWanted,
          extra: referenceValues,
        });
  const ticks = stream ? [] : valueTicks(domain, ticksWanted);
  const formatTick = tickFormat ?? tickFormatter(format, domain, ticks);
  const insets: Insets = {
    ...areaInsets({
      ticks: ticks.map(formatTick),
      labels: stream ? "none" : labels,
      density,
      events: events.length > 0,
    }),
    ...(stream ? { left: density === "tile" ? 8 : 12, right: density === "tile" ? 8 : 12 } : {}),
    ...insetOverrides,
  };

  const coloursOf = (key: string) =>
    seriesColours(config, key, theme).map((colour) => cssToRgb(colour) ?? FALLBACK);
  const colours: Rgb[][] = stream
    ? stacked.map(coloursOf)
    : [coloursOf(threshold!.above), coloursOf(threshold!.below)];
  const swatchOf = (stops: readonly Rgb[]) => rgbCss(gradientAt(stops, 0.7));

  const warnings = [
    ...(streamStyle?.warnings.map((warning) => warning.message) ?? []),
    stream?.clipped ? "A stream draws amounts; values below zero are drawn as zero." : "",
    kind === "threshold" && keys.length > 1
      ? `A threshold area draws one series; drawing “${keys[0]}”.`
      : "",
    mode === "line"
      ? "Filling from a threshold implies an amount; a rate is drawn as a line in the two colours."
      : "",
  ]
    .filter(Boolean)
    .join("\n");
  useEffect(() => {
    if (process.env.NODE_ENV === "production" || !warnings) return;
    for (const message of warnings.split("\n")) warnOnce(`AreaChart “${label}”: ${message}`);
  }, [warnings, label]);

  const shortFormat = times ? timeTickFormat(span) : null;
  const titleFormat = times ? timeTitleFormat(span) : null;
  const shortName = (i: number) =>
    xLabel?.(data[i], i) ??
    (times && shortFormat ? shortFormat(times[i]) : String(data[i]?.[xKey] ?? ""));
  const title = (i: number) =>
    xTitle?.(data[i], i) ?? (times && titleFormat ? titleFormat(times[i]) : shortName(i));

  /* ——— States ——— */
  const known = values.some((row) => row.some(Number.isFinite));
  const state = error ? "error" : loading ? "loading" : !count || !known ? "empty" : null;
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

  const scene: LayersScene = {
    theme,
    kind,
    mode,
    insets,
    times,
    domain,
    rows: stream ? [stream.baseline, ...stream.thickness] : [values[0]],
    colours,
    threshold: threshold?.value ?? 0,
    active,
    replay,
  };

  /* A model in stacking order for the tooltip card (top of the stream first). */
  const cardModel = areaModel({
    values: order.map((k) => values[k]),
    stack: "stacked",
    tickCount: ticksWanted,
  });
  const lineValues = values[0] ?? [];
  const isAbove = (i: number) => lineValues[i] >= (threshold?.value ?? 0);
  const sideColour = (i: number) => swatchOf(colours[isAbove(i) ? 0 : 1] ?? []);
  const showTooltip = tooltip !== false;
  const allReferences: readonly AreaReference[] = threshold
    ? [{ value: threshold.value, label: threshold.label, dashed: false }, ...references]
    : references;

  /* ——— Labels and the tooltip follow the liquid every frame ——— */
  const onFrame = (f: LayersFrame) => {
    onLayersFrame?.(f);
    const obstacles: Rect[] = [];
    const topRow = f.points[f.points.length - 1] ?? [];
    moveMarker(marker.current, f.focus && f.focus.amount > 0.3 ? f.focus : null);
    const card = tip.current;
    const anchorY = active !== null ? topRow[active] : NaN;
    if (card && active !== null && Number.isFinite(anchorY)) {
      const below = kind === "threshold" && !isAbove(active);
      const at = liquidTooltipPosition(
        { x: f.xs[active], y: below ? Math.min(anchorY, f.level) : anchorY },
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
    if (f.focus)
      obstacles.push({
        left: f.focus.x - 12,
        right: f.focus.x + 12,
        top: f.focus.y - 12,
        bottom: f.focus.y + 12,
      });

    if (stream) {
      // Each layer named inside its widest stretch, once the pour has passed it.
      stacked.forEach((key, k) => {
        const element = names.current.get(key);
        if (!element) return;
        const lower = f.samples[k],
          upper = f.samples[k + 1];
        const text = plain(seriesName(key), key);
        const spot =
          labels === "none" || f.entering || !lower || !upper
            ? null
            : streamLabelSpot(lower, upper, f.from, f.step, {
                width: textWidth(text, TYPE.label) + 4,
                height: 18,
                left: f.plot.left + 8,
                right: f.plot.right - 8,
              });
        if (spot) element.style.transform = `translate(${spot.x}px, ${spot.y}px)`;
        element.dataset.shown = String(!!spot);
        element.dataset.dim = String(active !== null);
      });
      return;
    }

    // Threshold: the best, worst and latest, above the line when above the threshold, below it
    // when below, clear of the surface across their width.
    const priorities = areaLabelPlan(lineValues, {
      mode: labels,
      active,
      tooltip: showTooltip,
      reached: f.reached,
      xs: f.xs,
    });
    for (const reference of references)
      if ("value" in reference && typeof reference.label === "string") {
        const y = valueToY(reference.value, f.plot, domain);
        const w = textWidth(reference.label, TYPE.micro) + 6;
        obstacles.push({ left: f.plot.right - w, top: y - 19, right: f.plot.right, bottom: y });
      }
    if (threshold?.label) {
      const w = textWidth(threshold.label, TYPE.micro) + 6;
      obstacles.push({
        left: f.plot.right - w,
        top: f.level - 19,
        right: f.plot.right,
        bottom: f.level,
      });
    }
    const requests: ValueLabelRequest[] = lineValues.map((value, i) => {
      const y = topRow[i];
      if (!Number.isFinite(y) || priorities[i] <= 0)
        return { id: `v${i}`, x: 0, y: 0, side: "above", priority: 0 };
      // Above the surface over the threshold, under the trough below it, clear across the label's
      // width either way; never flipped into the fill (it hides where there's no room outside).
      const above = isAbove(i);
      const w =
        figureWidth(formatValue(value, format), TYPE.figure) * (active === i ? LIFT : 1) + 4;
      const left = Math.max(f.plot.left - 4, Math.min(f.width - w, f.xs[i] - w / 2));
      const anchor = above
        ? Math.min(y, surfaceCeiling(f.top.samples, f.top.from, f.top.step, left, left + w))
        : Math.max(y, surfaceFloor(f.top.samples, f.top.from, f.top.step, left, left + w));
      return {
        id: `v${i}`,
        x: f.xs[i],
        y: anchor,
        side: above ? "above" : "below",
        flip: false,
        offset: above ? 11 : 9,
        priority: priorities[i],
        lifted: active === i,
      };
    });
    valueLabels.place(requests, {
      bounds: { left: f.plot.left - 4, top: 0, right: f.width, bottom: f.plot.bottom - 2 },
      obstacles,
    });
  };

  /* ——— Reading aloud and the data table ——— */
  const formatted = (value: number) => formatValue(value, format);
  const describeRow = (i: number) => {
    if (kind === "threshold") {
      const value = lineValues[i];
      const gap = value - threshold!.value;
      const name = threshold!.label?.toLowerCase() ?? formatted(threshold!.value);
      const where = !Number.isFinite(value)
        ? ""
        : gap === 0
          ? `, at ${name}`
          : `, ${formatValue(Math.abs(gap), { ...format, signed: false })} ${gap > 0 ? "above" : "below"} ${name}`;
      return `${title(i)}: ${plain(seriesName(drawn[0]), drawn[0])} ${formatted(value)}${where}.`;
    }
    const parts = drawn.map(
      (key, k) => `${plain(seriesName(key), key)} ${formatted(values[k][i])}`,
    );
    return `${title(i)}: total ${formatted(stream!.totals[i])}, ${parts.join(", ")}.`;
  };
  const columns = [
    plain(config[xKey]?.label, xKey.charAt(0).toUpperCase() + xKey.slice(1)),
    ...drawn.map((key) => plain(seriesName(key), key)),
    ...(stream ? ["Total"] : []),
  ];
  const tableRows = data.map((_, i) => [
    title(i),
    ...drawn.map((_, k) => formatted(values[k][i])),
    ...(stream ? [formatted(stream.totals[i])] : []),
  ]);

  const topColours = stream ? (colours[colours.length - 1] ?? []) : (colours[0] ?? []);
  const thresholdNote = (i: number) => {
    if (!threshold) return null;
    const value = lineValues[i];
    if (!Number.isFinite(value)) return null;
    const gap = value - threshold.value;
    const good = gap === 0 || gap > 0 === ((threshold.better ?? "above") === "above");
    const name = threshold.label ?? formatted(threshold.value);
    return (
      <span className={`${styles.thresholdNote} ${roles.caption}`} data-good={good}>
        <span className={styles.dot} style={{ background: sideColour(i) }} aria-hidden="true" />
        {gap === 0 ? (
          <>At {name}</>
        ) : (
          <>
            <Figure
              value={Math.abs(gap)}
              kind={format.kind}
              decimals={format.decimals}
              unit={format.unit}
              className={roles.figureS}
            />
            {gap > 0 ? "above" : "below"} {name.toLowerCase()}
          </>
        )}
      </span>
    );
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
      pick={(x, _y, size) => {
        const p = plotRect(size, insets);
        if (x < p.left - 18 || x > p.right + 18) return null;
        return nearestIndex(xPositions(count, p.left, p.right, times), x);
      }}
      label={label}
      describe={describe ?? describeRow}
      table={{ caption: label, columns, rows: tableRows }}
      plotRef={plotRef}
      className={`${styles.frame} ${className ?? ""}`}
    >
      {axes && !stream && (
        <ValueAxis ticks={ticks} format={formatTick} domain={domain} insets={insets} />
      )}
      <VariantLayer
        scene={scene}
        onFrame={onFrame}
        plotRef={plotRef}
        colours={colours}
        theme={theme}
        mode={mode}
        layers={stream ? stacked.length : 1}
      />
      {axes && (
        <Marks
          references={allReferences}
          events={events}
          domain={domain}
          insets={insets}
          count={count}
          times={times}
        />
      )}
      {axes && (
        <XAxis
          count={count}
          times={times}
          names={data.map((_, i) => shortName(i))}
          insets={insets}
          tint={(t) => rgbCss(gradientAt(topColours, t))}
        />
      )}
      <FocusMarker
        ref={marker}
        colour={active !== null && kind === "threshold" ? sideColour(active) : swatchOf(topColours)}
        visible={false}
      />
      {stream &&
        stacked.map((key) => (
          <span
            key={key}
            ref={(element) => {
              if (element) names.current.set(key, element);
              else names.current.delete(key);
            }}
            className={`${styles.streamName} ${roles.label}`}
            data-shown="false"
            aria-hidden="true"
          >
            {seriesName(key)}
          </span>
        ))}
      {!stream &&
        lineValues.map((value, i) => (
          <ValueLabel key={`v${i}`} ref={valueLabels.ref(`v${i}`)} active={active === i}>
            <Figure
              value={value}
              kind={format.kind}
              decimals={format.decimals}
              signed={format.signed}
              unit={format.unit}
              className={`${roles.figureS} ${roles.lift}`}
            />
          </ValueLabel>
        ))}
      {showTooltip && active !== null && active < count && (
        <AreaTooltipCard
          ref={tip}
          index={active}
          model={cardModel}
          keys={stacked}
          line={kind === "threshold"}
          percent={false}
          format={format}
          title={title}
          shortName={shortName}
          seriesName={seriesName}
          swatch={(k) => swatchOf(colours[stream ? k : isAbove(active) ? 0 : 1] ?? [])}
          tint={(i) => (stream ? swatchOf(topColours) : sideColour(i))}
          range={null}
          projected={false}
          extra={thresholdNote(active)}
        />
      )}
    </ChartFrame>
  );
}

/* ——— The variant liquid layer: canvases and crisp SVG parts ——— */

function VariantLayer({
  scene,
  onFrame,
  plotRef,
  colours,
  theme,
  mode,
  layers,
}: {
  scene: LayersScene;
  onFrame: (frame: LayersFrame) => void;
  plotRef: RefObject<HTMLDivElement | null>;
  colours: readonly (readonly Rgb[])[];
  theme: "dark" | "light";
  mode: AreaMode;
  layers: number;
}) {
  const id = useId().replace(/:/g, "");
  const { box, canvasRef, lineCanvas, svg, pointer, release } = useLiquidLayers({
    scene,
    onFrame,
  });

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

  const stream = scene.kind === "stream";
  const light = theme === "light";
  const canvases = stream ? Math.max(1, Math.ceil(layers / LAYERS_PER_CANVAS)) : 2;
  const edges = stream ? layers + 1 : 1;
  /** An edge's colour: a stream's interface takes the layer under it (the bottom edge the first
   * layer's), a threshold's line its side's colour. Luminous on dark, the pigment on light. */
  const edgeStops = (k: number) => (stream ? colours[Math.max(0, k - 1)] : colours[k]) ?? [];
  const edgeColour = (stops: readonly Rgb[], t: number) => {
    const c = gradientAt(stops, t);
    return light ? c : mix(c, WHITE, 0.55);
  };
  const STOPS = [0, 0.25, 0.5, 0.75, 1];
  const gradients = stream ? edges : 2;
  return (
    <div ref={box} className={styles.layer}>
      {Array.from({ length: canvases }, (_, i) => (
        <canvas key={i} ref={canvasRef(i)} className={styles.canvas} aria-hidden="true" />
      ))}
      <canvas ref={lineCanvas} className={styles.lines} aria-hidden="true" />
      <svg ref={svg} className={styles.svg} data-mode={mode} aria-hidden="true">
        <defs>
          {Array.from({ length: gradients }, (_, k) => (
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
                    stopColor={rgbCss(edgeColour(edgeStops(k), t))}
                    stopOpacity={i === 0 ? 0.6 : 1}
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
                  <stop
                    key={t}
                    offset={t}
                    stopColor={rgbCss(gradientAt((stream ? colours[k] : colours[k]) ?? [], t))}
                  />
                ))}
              </linearGradient>
            </Fragment>
          ))}
          <clipPath id={`${id}-above`}>
            <rect data-role="clip-above" />
          </clipPath>
          <clipPath id={`${id}-below`}>
            <rect data-role="clip-below" />
          </clipPath>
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
        <g className={styles.bodies}>
          {Array.from({ length: stream ? layers : 2 }, (_, k) => (
            <path key={k} data-role="body" data-layer={k} fill={`url(#${id}-fill-${k})`} />
          ))}
        </g>
        <g data-role="beam" className={styles.beam} opacity="0">
          <rect data-width="1" fill={`url(#${id}-beam)`} />
          {!light && <rect data-width="6" fill={`url(#${id}-beam)`} opacity="0.18" />}
        </g>
        {stream
          ? Array.from({ length: edges }, (_, k) => (
              <path
                key={k}
                data-role="edge"
                data-layer={k}
                className={styles.edge}
                data-top={k === 0 || k === edges - 1}
                stroke={`url(#${id}-edge-${k})`}
              />
            ))
          : (["above", "below"] as const).map((side, k) => (
              <g key={side} clipPath={`url(#${id}-${side})`}>
                <path
                  data-role="edge"
                  data-layer={0}
                  className={styles.edge}
                  data-top="true"
                  stroke={`url(#${id}-edge-${k})`}
                />
              </g>
            ))}
      </svg>
    </div>
  );
}
