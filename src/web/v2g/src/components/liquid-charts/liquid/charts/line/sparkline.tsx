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
  ChartState,
  cssToRgb,
  Figure,
  FocusMarker,
  MarkSurface,
  noop,
  ReferenceBand,
  seriesColour,
  useActive,
  useChartFrame,
  type ChartConfig,
  type Insets,
  type Rgb,
  type Theme,
} from "@/components/liquid-charts/liquid/core";
import {
  extremes,
  figureWidth,
  formatValue,
  lineGeometry,
  pointIds,
  sparkDomain,
  sparkSummary,
  textWidth,
  TYPE,
  type LineCurve,
  type LineFormat,
  type Value,
} from "./layout";
import { useLineMarks, type LineFrame, type LineScene } from "./line-marks";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { useRef, type ReactNode } from "react";
import { placeMarker } from "./series-stroke";
import "./sparkline.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-sparkline-");

export type SparklineProps = {
  /** The readings, oldest first; null for a gap. */
  data: readonly Value[];
  /** Colour and name come from here. */
  config: ChartConfig;
  /** The config key to colour by. Default: the first. */
  series?: string;
  /** A name per reading ("Mon 13"), for the readout and the summary. */
  labels?: readonly string[];
  /** The same readings a period earlier: a quiet dashed line underneath. */
  compare?: readonly Value[];
  /** A quiet band: `range` spans the line's own low to high, two values a normal range, two series
   * an envelope around the line. */
  band?: "range" | readonly [number, number] | { lower: readonly Value[]; upper: readonly Value[] };
  /** The latest reading: its stretch burns a little brighter and a small marker breathes there.
   * Default true. */
  last?: boolean;
  /** Light (the default) or plain flat strokes. */
  material?: "light" | "flat";
  /** The value beside the line: the latest at rest, the focused one while scrubbing. `none` leaves
   * the reading to the page (through `onActiveChange`). */
  readout?: "end" | "none";
  curve?: LineCurve;
  format?: LineFormat;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  replay?: number;
  /** The accessible name; a summary of the line (where it went, its low and high) follows it. */
  label: string;
  describe?: (index: number) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.56, 0.56];

/**
 * A tiny line for tiles and tables: no axes, the line in light with a small marker breathing at
 * its latest reading, an optional quiet band (its own range, a normal range or an envelope) and a
 * previous period. It reads in words for assistive
 * tech (where it went, its low and high), and scrubs by pointer or keyboard like every chart, with
 * the focused reading beside it.
 */
export function Sparkline({
  data,
  config,
  series,
  labels,
  compare,
  band,
  last = true,
  material = "light",
  readout = "end",
  curve = "monotone",
  format = { kind: "number" },
  theme: themeProp,
  height = 40,
  active: activeProp,
  onActiveChange,
  loading = false,
  empty,
  error,
  replay = 0,
  label,
  describe,
  className,
}: SparklineProps) {
  const theme = usePageTheme(themeProp);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const marker = useRef<HTMLSpanElement>(null);
  const focusLine = useRef<HTMLSpanElement>(null);
  const key = series ?? Object.keys(config)[0] ?? "value";
  const colour = seriesColour(config, key, theme);
  const ids = pointIds(data.map((_, i) => labels?.[i] ?? String(i)));
  const ends = extremes(data);
  const range: readonly [number, number] | null =
    band === "range"
      ? ends.min !== null && ends.max !== null
        ? [data[ends.min] as number, data[ends.max] as number]
        : null
      : Array.isArray(band)
        ? (band as readonly [number, number])
        : null;
  const envelope =
    band && band !== "range" && !Array.isArray(band)
      ? (band as { lower: readonly Value[]; upper: readonly Value[] })
      : null;
  const domain = sparkDomain(
    [...data, ...(compare ?? [])],
    [
      ...(range ?? []),
      ...(envelope
        ? [...envelope.lower, ...envelope.upper].filter((v): v is number => v !== null)
        : []),
    ],
  );
  const shown =
    active !== null && data[active] !== null && data[active] !== undefined ? active : ends.last;
  const widest = data.reduce<number>(
    (w, v, i) =>
      Math.max(
        w,
        figureWidth(formatValue(v, format).replace(/\s/g, ""), TYPE.figure),
        labels?.[i] ? textWidth(labels[i], TYPE.micro) : 0,
      ),
    0,
  );
  const insets: Insets = {
    left: 4,
    right: readout === "end" ? Math.ceil(widest) + 14 : 5,
    top: 5,
    bottom: 5,
  };
  const geometryFor = (w: number, h: number) =>
    lineGeometry({ count: data.length, width: w, height: h, insets, domain });
  const summary = sparkSummary(data, { format, labels });

  const scene = (w: number, h: number): LineScene => {
    const g = geometryFor(w, h);
    const tint = cssToRgb(colour) ?? FALLBACK;
    const at = (values: readonly Value[]) =>
      values.map((v, i) => ({ id: ids[i], x: g.x(i), y: v === null ? null : g.y(v) }));
    return {
      plot: g.plot,
      curve,
      focusX: active === null ? null : g.x(active),
      focus: active === null ? null : { key, index: active },
      lines: [
        ...(compare
          ? [
              {
                key: "compare",
                colour: tint,
                width: 1.25,
                lit: 1,
                compare: true,
                points: at(compare),
              },
            ]
          : []),
        {
          key,
          colour: tint,
          width: 1.5,
          lit: 1,
          tip: last && ends.last !== null ? g.x(ends.last) : null,
          points: at(data),
        },
      ],
      bands: envelope
        ? [
            {
              key: "envelope",
              colour: tint,
              lit: 1,
              points: envelope.lower.map((lo, i) => {
                const hi = envelope.upper[i] ?? null;
                return {
                  id: ids[i],
                  x: g.x(i),
                  lower: lo === null || hi === null ? null : g.y(lo),
                  upper: lo === null || hi === null ? null : g.y(hi),
                };
              }),
            },
          ]
        : [],
    };
  };

  /** The latest marker rides the last reading; flat lines also get a hairline at the focused one
   * (light marks it with its own flare). */
  const onFrame = (frame: LineFrame) => {
    const line = frame.lines.find((l) => l.key === key);
    const latest = ends.last === null ? undefined : line?.points[ends.last];
    placeMarker(marker.current, latest, last && !!latest && latest.x <= frame.reveal + 1);
    const hair = focusLine.current;
    if (!hair) return;
    const point = active === null ? undefined : line?.points[active];
    if (point) hair.style.transform = `translateX(${Math.round(point.x - 0.5)}px)`;
    hair.style.top = `${frame.plot.top - 3}px`;
    hair.style.height = `${frame.plot.bottom - frame.plot.top + 6}px`;
    hair.style.opacity = point && frame.material === "flat" ? "1" : "0";
  };

  const failed = error || loading || !data.length || ends.first === null;
  if (failed) {
    const kind = error ? "error" : loading ? "loading" : "empty";
    return (
      <div className={`${styles.spark} ${className ?? ""}`} style={{ height }}>
        <ChartState
          kind={kind}
          compact
          message={kind === "error" ? (error === true ? undefined : error) : (empty ?? "No data")}
        />
      </div>
    );
  }

  const say = (i: number) =>
    `${labels?.[i] ?? `Reading ${i + 1}`}: ${formatValue(data[i] ?? null, format)}${
      compare ? `, ${formatValue(compare[i] ?? null, format)} a period earlier` : ""
    }.`;
  return (
    <ChartFrame
      theme={theme}
      height={height}
      insets={insets}
      count={data.length}
      active={active}
      onActiveChange={setActive}
      pick={(x, _, size) => geometryFor(size.width, size.height).indexAt(x)}
      label={`${label}. ${summary}`}
      describe={describe ?? say}
      table={{
        caption: label,
        columns: ["Reading", "Value", ...(compare ? ["A period earlier"] : [])],
        rows: data.map((v, i) => [
          labels?.[i] ?? `Reading ${i + 1}`,
          formatValue(v, format),
          ...(compare ? [formatValue(compare[i] ?? null, format)] : []),
        ]),
      }}
      className={`${styles.frame} ${className ?? ""}`}
    >
      {range && <RangeBand from={range[0]} to={range[1]} geometryFor={geometryFor} />}
      <span ref={focusLine} className={styles.focusLine} aria-hidden="true" />
      <SparkMarks
        key={material}
        theme={theme}
        replay={replay}
        scene={scene}
        onFrame={onFrame}
        material={material}
      />
      {last && <FocusMarker ref={marker} colour={colour} variant="latest" visible={false} />}
      {readout === "end" && shown !== null && (
        <span className={styles.readout} data-active={active !== null} aria-hidden="true">
          <Figure
            value={data[shown] as number}
            kind={format.kind}
            decimals={format.decimals}
            signed={format.signed}
            unit={format.unit}
            className={roles.figureS}
          />
          {active !== null && labels?.[active] && (
            <span className={`${styles.when} ${roles.micro}`}>{labels[active]}</span>
          )}
        </span>
      )}
    </ChartFrame>
  );
}

function RangeBand({
  from,
  to,
  geometryFor,
}: {
  from: number;
  to: number;
  geometryFor: (w: number, h: number) => ReturnType<typeof lineGeometry>;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  return <ReferenceBand from={from} to={to} position={geometryFor(size.width, size.height).y} />;
}

function SparkMarks(props: {
  theme: Theme;
  replay: number;
  scene: (width: number, height: number) => LineScene;
  onFrame: (frame: LineFrame) => void;
  material: "light" | "flat";
}) {
  const { box, svg } = useLineMarks({ ...props, onFrame: props.onFrame ?? noop });
  return <MarkSurface box={box} svg={svg} />;
}
