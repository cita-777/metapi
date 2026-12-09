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
  Figure,
  MarkLayer,
  moveTooltip,
  plotRect,
  resolveStyle,
  textWidth,
  TYPE,
  useChartFrame,
  type BarFrame,
  type BarMark,
  type DotFrame,
  type DotMark,
  type Insets,
  type StyleSpec,
  type Theme,
} from "@/components/liquid-charts/liquid/core";
import { useEffect, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import { useLiquidShapes, type LiquidFrame, type LiquidShape } from "./liquid-shapes";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import { fitTicks, type DistributionFormat } from "./layout";
import "@/components/liquid-charts/liquid/core/type.css";
import { GlassLayer } from "@/components/liquid-charts/liquid/glass";
import { useDotMarks } from "@/components/liquid-charts/liquid/dots";
import "./distribution.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-distribution-");

export const plain = (node: ReactNode, fallback: string) =>
  typeof node === "string" || typeof node === "number" ? String(node) : fallback;

/** A figure in a distribution format (its kind, decimals, sign and unit). */
export function Fig({
  value,
  format,
  className = roles.figureS,
}: {
  value: number;
  format: DistributionFormat;
  className?: string;
}) {
  return (
    <Figure
      value={value}
      kind={format.kind}
      decimals={format.decimals}
      signed={format.signed}
      unit={format.unit}
      className={className}
    />
  );
}

/** Sets a card at a spot: in place the first time, then gliding (its CSS transition). */
export function placeAt(card: HTMLElement, left: number, top: number) {
  moveTooltip(card, left, top);
}

/** Moves a focus marker to a point (or hides it), every frame. */
export function moveMarker(node: HTMLElement | null, at: { x: number; y: number } | null) {
  if (!node) return;
  node.style.transition = "opacity 160ms ease-out";
  if (at)
    node.style.transform = `translate(${Math.round(at.x * 100) / 100}px, ${Math.round(at.y * 100) / 100}px)`;
  node.dataset.visible = String(!!at);
}

/**
 * Arrow keys in two directions: the frame steps items with its own keys, and these handlers take
 * the other axis (a value along a violin or a ridge). Returns a capture handler for a wrapper.
 */
export function axisKeys(
  handlers: Partial<Record<"ArrowUp" | "ArrowDown" | "ArrowLeft" | "ArrowRight", () => boolean>>,
) {
  return (event: KeyboardEvent<HTMLDivElement>) => {
    const handler = handlers[event.key as keyof typeof handlers];
    if (handler && handler()) {
      event.preventDefault();
      event.stopPropagation();
    }
  };
}

/* ——— Glass bars, flat where the rules or the browser say so ——— */

export type BarLayerProps = {
  theme: Theme;
  replay: number;
  layout: (width: number, height: number) => BarMark[];
  onFrame: (bars: BarFrame[], width: number, height: number) => void;
};

/**
 * Glass bars (the core's mark layer) with the same bars drawn flat when the style rules say so
 * (thinner than 5 px, too many, or forced) or the browser has no WebGL. Glass stays mounted while
 * flat draws, so a resize back past the rule is seamless and never replays the entrance.
 */
export function BarLayer({
  spec,
  material,
  smallestFor,
  ...layer
}: BarLayerProps & {
  spec: StyleSpec;
  material?: "glass" | "flat";
  /** The thinnest bar at a size, px, for the 5 px rule. */
  smallestFor?: (width: number, height: number) => number;
}) {
  const { size } = useChartFrame();
  const smallest = size.width && smallestFor ? smallestFor(size.width, size.height) : undefined;
  const style = resolveStyle({ ...spec, smallestMark: smallest, material });
  return (
    <MarkLayer
      Glass={GlassLayer}
      {...layer}
      flat={material === "flat"}
      fallback={style.materials.solid === "flat"}
    />
  );
}

/** Each row's name down the left, the rest dimming while one is in focus. `at` places a row's name
 * for a size, frame px. `active` defaults to the frame's focus. */
export function RowNames({
  names,
  at,
  active,
}: {
  names: readonly string[];
  at: (width: number, height: number) => (index: number) => number;
  active?: number | null;
}) {
  const frame = useChartFrame();
  if (!frame.size.width) return null;
  return (
    <CategoryAxis
      orientation="left"
      labels={names}
      position={at(frame.size.width, frame.size.height)}
      active={active === undefined ? frame.active : active}
      dim
    />
  );
}

/* ——— Outliers: round glass beads (the core's bead layer), flat without WebGL ——— */

/**
 * The values past a box's whiskers. Each is a small glass bead in its box's tint, smoked with
 * the rest when another box is in focus. Without WebGL they draw as short flat ticks across the
 * spine, never as plain circles.
 */
export function Outliers({
  theme,
  replay,
  layout,
  onFrame,
}: {
  theme: Theme;
  replay: number;
  layout: (width: number, height: number) => DotMark[];
  onFrame?: (dots: DotFrame[], width: number, height: number) => void;
}) {
  const [webgl, setWebgl] = useState(true);
  return webgl ? (
    <GlassBeads
      theme={theme}
      replay={replay}
      layout={layout}
      onFrame={onFrame}
      onUnavailable={() => setWebgl(false)}
    />
  ) : (
    <FlatOutliers layout={layout} />
  );
}

function GlassBeads({
  onUnavailable,
  ...props
}: {
  theme: Theme;
  replay: number;
  layout: (width: number, height: number) => DotMark[];
  onFrame?: (dots: DotFrame[], width: number, height: number) => void;
  onUnavailable: () => void;
}) {
  const { box, canvas, available } = useDotMarks({ ...props, depth: 0.7 });
  useEffect(() => {
    if (!available) onUnavailable();
  }, [available, onUnavailable]);
  return (
    <div ref={box} className={styles.layer}>
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
    </div>
  );
}

function FlatOutliers({ layout }: { layout: (width: number, height: number) => DotMark[] }) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const dots = layout(size.width, size.height);
  return (
    <svg className={styles.svg} aria-hidden="true">
      {dots.map((dot) => (
        <line
          key={dot.key}
          x1={dot.x - dot.r * 1.4}
          x2={dot.x + dot.r * 1.4}
          y1={dot.y}
          y2={dot.y}
          className={styles.outlierTick}
          style={
            {
              stroke: `rgb(${dot.tint.map((c) => Math.round(c * 255)).join(" ")})`,
              opacity: 0.35 + 0.55 * dot.lit,
            } as CSSProperties
          }
        />
      ))}
    </svg>
  );
}

/* ——— Liquid ——— */

/** The liquid layer: a canvas of poured shapes and a canvas of light lines over it. */
export function LiquidLayer({
  theme,
  replay,
  layout,
  onFrame,
  blend,
  flat,
}: {
  theme: Theme;
  replay: number;
  layout: (width: number, height: number) => LiquidShape[];
  onFrame?: (frame: LiquidFrame) => void;
  blend?: "normal" | "overlay";
  flat?: boolean;
}) {
  const { box, canvas, lineCanvas } = useLiquidShapes({
    theme,
    replay,
    layout,
    onFrame,
    blend,
    flat,
  });
  return (
    <div ref={box} className={styles.layer}>
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
      <canvas ref={lineCanvas} className={styles.lines} aria-hidden="true" />
    </div>
  );
}

/* ——— A value axis along x: hairlines up the plot, figures under it ——— */

export function XValueAxis({
  ticks,
  domain,
  insets,
  format,
  lines = true,
  active = null,
}: {
  ticks: readonly number[];
  domain: readonly [number, number];
  insets: Insets;
  format: (value: number) => string;
  lines?: boolean;
  /** A value to name in a pill under the axis (the probe); ticks near it step aside. */
  active?: { value: number; label: string; tint: string } | null;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const plot = plotRect(size, insets);
  const x = (v: number) =>
    plot.left + ((v - domain[0]) / (domain[1] - domain[0] || 1)) * (plot.right - plot.left);
  const shown = new Set(fitTicks(ticks, x, format));
  const room = active ? textWidth(active.label, TYPE.label) / 2 + 16 : 0;
  return (
    <div className={styles.axis} aria-hidden="true">
      {ticks.map((value) => {
        const at = x(value);
        const hidden =
          !shown.has(value) ||
          (active &&
            Math.abs(at - x(active.value)) < room + textWidth(format(value), TYPE.micro) / 2);
        return (
          <span
            key={value}
            className={styles.vgrid}
            data-lines={lines}
            style={{ left: at, top: plot.top, bottom: size.height - plot.bottom }}
          >
            {!hidden && <span className={`${styles.vtick} ${roles.micro}`}>{format(value)}</span>}
          </span>
        );
      })}
      {active && (
        <span
          className={`${styles.probe} ${roles.label}`}
          style={
            {
              left: Math.max(room - 12, Math.min(size.width - room + 12, x(active.value))),
              top: plot.bottom + 4,
              "--tint": active.tint,
            } as CSSProperties
          }
        >
          {active.label}
        </span>
      )}
    </div>
  );
}
