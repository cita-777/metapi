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
"use client";

import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import {
  bandPath,
  gradientAt,
  mix,
  monotoneCurve,
  pourY,
  rgbCss,
  sampleCount,
  sampleCurve,
  sampledAt,
  samplesPath,
  xPositions,
  type AreaMode,
} from "./layout";
import {
  MODEL_HEIGHT,
  MODEL_WIDTH,
  Pour,
  Ripple,
  ripplePins,
  Springs,
} from "@/components/liquid-charts/liquid/pour/liquid-motion";
import {
  createLiquidRenderer,
  LIQUID_LAYERS,
  type LiquidRenderer,
} from "@/components/liquid-charts/liquid/pour/liquid-renderer";
import { createLightLines, type LightLine } from "@/components/liquid-charts/liquid/core/light-lines";
import type { Insets, Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { useCallback, useEffect, useRef, useState } from "react";
import { chartPresence } from "@/components/liquid-charts/liquid/core/presence";
import type { Rgb, Theme } from "@/components/liquid-charts/liquid/core/colour";
import { clamp } from "@/components/liquid-charts/liquid/core/geometry";
import { splitPaths } from "./variants";

/** What the variant engine draws. Values are in value units. */
export type LayersScene = {
  theme: Theme;
  kind: "stream" | "threshold";
  /** Liquid, flat (no WebGL, or forced) or, for a threshold over a rate, a line. */
  mode: AreaMode;
  insets: Insets;
  times: readonly number[] | null;
  domain: readonly [number, number];
  /** A stream: its baseline, then each layer's thickness, in stacking order (`[row][point]`). A
   * threshold: one row, the values. */
  rows: readonly (readonly number[])[];
  /** A stream: colour stops per layer in stacking order. A threshold: above, then below. */
  colours: readonly (readonly Rgb[])[];
  /** A threshold's value. */
  threshold: number;
  active: number | null;
  replay: number;
};

/** Where things are this frame, for labels and the tooltip. Frame px. */
export type LayersFrame = {
  width: number;
  height: number;
  plot: Rect;
  xs: number[];
  /** A stream: each interface's y at each point (bottom edge first, layers + 1 rows). A
   * threshold: one row, the line. NaN where missing or not yet poured. */
  points: number[][];
  /** The same interfaces sampled at an even step. */
  samples: Float32Array[];
  from: number;
  step: number;
  /** The top edge's samples, for tooltip and label ceilings. */
  top: { samples: Float32Array; from: number; step: number };
  /** Px up to which the surface is exactly the data. */
  reached: number;
  entering: boolean;
  /** The threshold's y (a stream: the plot's middle). */
  level: number;
  focus: { x: number; y: number; amount: number } | null;
  latest: { x: number; y: number } | null;
  line: boolean;
};

/** Layers per liquid canvas: as many as the renderer pours at once. */
export const LAYERS_PER_CANVAS = LIQUID_LAYERS;

const attr = (node: Element | null | undefined, name: string, value: string | number) => {
  if (!node) return;
  const next = String(value);
  if (node.getAttribute(name) !== next) node.setAttribute(name, next);
};
const INK: Rgb = [0.08, 0.08, 0.08];
const BEAM_REACH = 0.34;

function sameGrid(a: readonly (readonly number[])[], b: readonly (readonly number[])[]) {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (let k = 0; k < a.length; k++) {
    if (a[k].length !== b[k].length) return false;
    for (let i = 0; i < a[k].length; i++)
      if (!Object.is(a[k][i], b[k][i]) && !(Number.isNaN(a[k][i]) && Number.isNaN(b[k][i])))
        return false;
  }
  return true;
}

/**
 * The engine behind the stream and threshold areas, built on the same liquid, motion and light
 * as `useLiquidArea`.
 *
 * - A stream pours its layers onto its moving baseline (the renderer's per-sample `floors`), up to
 *   eight layers to a canvas, each further group on the interface below it. The stream pours from
 *   its middle outwards, and a ripple towards the pointer moves the whole ribbon.
 * - A threshold pours from the threshold: above it up from the threshold on one canvas, below it
 *   hanging down from the threshold (`orientation: "down"`) on a second, so the liquid below has
 *   its lit surface at the line. Where the line is on the other side a canvas's liquid has no
 *   height and draws nothing, so the colours meet exactly where the line crosses; the edge is one
 *   stroke clipped either side of the threshold.
 *
 * Every canvas shares the page's one WebGL context. Without WebGL both draw flat.
 */
export function useLiquidLayers({
  scene,
  onFrame,
  bleed = 24,
}: {
  scene: LayersScene;
  onFrame?: (frame: LayersFrame) => void;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const lineCanvas = useRef<HTMLCanvasElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const canvases = useRef<(HTMLCanvasElement | null)[]>([]);
  const [available, setAvailable] = useState(true);
  const live = useRef({
    scene,
    onFrame,
    wake: () => {},
    pointer: (() => {}) as (x: number, y: number, time: number, type: string) => void,
    release: () => {},
  });

  useEffect(() => {
    live.current.scene = scene;
    live.current.onFrame = onFrame;
    live.current.wake();
  });

  useEffect(() => {
    const root = box.current,
      vector = svg.current;
    if (!root || !vector) return;
    const shared = live.current;
    const surfaces = new Map<HTMLCanvasElement, LiquidRenderer | null>();
    const light = lineCanvas.current ? createLightLines(lineCanvas.current) : null;
    let lineDrawn = false;
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduced = media.matches;
    const edge = bleed;
    let width = 0,
      height = 0,
      canvasWidth = 0,
      canvasHeight = 0,
      unavailable = false;
    const offset = { x: edge, y: edge };

    function surfaceFor(canvas: HTMLCanvasElement): LiquidRenderer | null {
      if (surfaces.has(canvas)) return surfaces.get(canvas)!;
      const renderer = createLiquidRenderer(canvas);
      if (!renderer) {
        unavailable = true;
        setAvailable(false);
      }
      surfaces.set(canvas, renderer);
      if (renderer) size(canvas, renderer);
      return renderer;
    }
    function size(canvas: HTMLCanvasElement, renderer: LiquidRenderer) {
      renderer.resize(canvasWidth, canvasHeight);
      canvas.style.left = `${-offset.x}px`;
      canvas.style.top = `${-offset.y}px`;
    }

    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      const ratio = pixelRatio();
      const fraction = (value: number) => ((((value * ratio) % 1) + 1) % 1) / ratio;
      width = r.width;
      height = r.height;
      offset.x = edge + fraction(r.left);
      offset.y = edge + fraction(r.top);
      canvasWidth = Math.ceil(width + offset.x + edge);
      canvasHeight = Math.ceil(height + offset.y + edge);
      for (const [canvas, renderer] of surfaces) if (renderer) size(canvas, renderer);
      light?.resize(width, height);
      lineDrawn = true;
      wake();
    });
    observer.observe(root);
    const presence = chartPresence(root, () => wake(), { redraw });

    const springs = new Springs();
    const ripple = new Ripple();
    let pour = new Pour();
    let replayed = shared.scene.replay;
    let rows = shared.scene.rows;
    springs.set(rows);
    if (reduced) pour.finish();
    let dataMoving = false;
    let focusX = NaN,
      focusVelocity = 0,
      focusAmount = 0;
    let pinsKey = "";
    let raf = 0,
      last = 0;

    const onMotion = () => {
      reduced = media.matches;
      if (reduced) {
        pour.finish();
        ripple.settle();
        springs.settle();
      }
      wake();
    };
    media.addEventListener("change", onMotion);

    function step(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
      // Offscreen or in a hidden tab: keep the liquid as it is and draw nothing until it is back.
      if (!presence.active) {
        last = 0;
        return;
      }
      const now = presence.clock(frameTime);
      const dt = last ? clamp((now - last) / 1000, 1 / 240, 1 / 30) : 1 / 60;
      last = now;
      // A settled frame (print, export) lands everything at once, as reduced motion does.
      const still = reduced || presence.settling;
      const s = shared.scene;
      const stream = s.kind === "stream";
      if (s.replay !== replayed) {
        replayed = s.replay;
        pour = new Pour();
        ripple.settle();
        springs.settle();
        if (still) pour.finish();
      }
      if (!sameGrid(s.rows, rows)) {
        rows = s.rows;
        springs.set(rows);
        pour.rush();
        dataMoving = true;
        if (still) springs.settle();
      }

      const plot: Rect = {
        left: s.insets.left,
        top: s.insets.top,
        right: Math.max(s.insets.left + 1, width - s.insets.right),
        bottom: Math.max(s.insets.top + 1, height - s.insets.bottom),
      };
      const plotW = plot.right - plot.left,
        plotH = plot.bottom - plot.top;
      const [d0, d1] = s.domain;
      const scale = plotH / (d1 - d0 || 1);
      const yOf = (v: number) => (Number.isFinite(v) ? plot.bottom - (v - d0) * scale : NaN);
      const count = s.rows[0]?.length ?? 0;
      const xs = xPositions(count, plot.left, plot.right, s.times);
      const S = sampleCount(plotW, stream ? 3 : 2);
      const sampleStep = plotW / (S - 1);
      const canvasList = canvases.current.filter((c): c is HTMLCanvasElement => !!c);
      const mode: AreaMode = s.mode === "liquid" && unavailable ? "flat" : s.mode;
      const line = mode === "line";

      // Motion.
      let moving = false;
      if (!still) {
        // The pour runs only on screen, once the chart is about a third visible.
        if (pour.active && presence.running) moving = pour.step(dt) || moving;
        const springing = springs.step(dt, d1 - d0);
        if (dataMoving && !springing) {
          dataMoving = false;
          if (!line) ripple.kick(-0.7);
        }
        moving = springing || moving;
      } else {
        pour.finish();
        springs.settle();
        dataMoving = false;
      }
      const key = xs.map((x) => ((x - plot.left) / plotW).toFixed(4)).join();
      if (key !== pinsKey) {
        pinsKey = key;
        ripple.setPins(ripplePins(xs.map((x) => (x - plot.left) / plotW)));
      }

      // Interfaces: a stream's baseline and each layer's top; a threshold's line.
      const interfaces: Float32Array[] = [];
      if (stream) {
        const base = sampleCurve(
          monotoneCurve(xs, springs.values[0].map(yOf)),
          plot.left,
          plot.right,
          S,
        );
        interfaces.push(base);
        for (let k = 1; k < springs.values.length; k++) {
          const thick = sampleCurve(
            monotoneCurve(
              xs,
              springs.values[k].map((v) => (Number.isFinite(v) ? Math.max(0, v) * scale : NaN)),
            ),
            plot.left,
            plot.right,
            S,
          );
          const below = interfaces[k - 1];
          const next = new Float32Array(S);
          for (let j = 0; j < S; j++) next[j] = below[j] - Math.max(0, thick[j]);
          interfaces.push(next);
        }
      } else
        interfaces.push(
          sampleCurve(monotoneCurve(xs, springs.values[0].map(yOf)), plot.left, plot.right, S),
        );
      const topIndex = interfaces.length - 1;
      const level = stream
        ? (plot.top + plot.bottom) / 2
        : clamp(yOf(s.threshold), plot.top, plot.bottom);

      // The ripple: a stream moves as one ribbon; a threshold's line moves on its own.
      if (count > 1 && !line && !still) {
        const surfaceModel = (node: number) => {
          const x = plot.left + (node / (ripple.nodes - 1)) * plotW;
          const y = sampledAt(interfaces[topIndex], plot.left, sampleStep, x);
          return Number.isFinite(y) ? ((y - plot.top) / plotH) * MODEL_HEIGHT : MODEL_HEIGHT;
        };
        moving = ripple.step(dt, surfaceModel) || moving;
        if (!ripple.still) {
          const k = plotH / MODEL_HEIGHT;
          for (let j = 0; j < S; j++) {
            const shift = ripple.offsetAt(j / (S - 1)) * k * (stream ? 0.6 : 1);
            if (shift) for (const row of interfaces) row[j] += shift;
          }
        }
      }

      // The pour: a stream grows from its middle; a threshold from the threshold.
      const entering = pour.active;
      const tip = entering ? plot.left + pour.front * plotW : plot.right + 1;
      const nose = entering ? pour.nose * plotW : 0;
      const reached = entering ? plot.left + pour.settled * plotW : Infinity;
      const poured = interfaces.map((row) => new Float32Array(row));
      if (entering)
        for (let j = 0; j < S; j++) {
          const x = plot.left + sampleStep * j;
          const middle = stream ? (interfaces[0][j] + interfaces[topIndex][j]) / 2 : level;
          for (let k = 0; k <= topIndex; k++)
            poured[k][j] = pourY(interfaces[k][j], x, tip, nose, middle);
        }
      const points = poured.map((row, k) =>
        xs.map((x, i) => {
          const known = stream
            ? Number.isFinite(springs.values[Math.min(k, springs.values.length - 1)][i])
            : Number.isFinite(springs.values[0][i]);
          if (!known || (entering && x > reached + 0.5)) return NaN;
          return sampledAt(row, plot.left, sampleStep, x);
        }),
      );

      // Focus glides between points and fades in and out.
      const active =
        s.active !== null && s.active >= 0 && s.active < count && xs[s.active] <= reached + 0.5
          ? s.active
          : null;
      const focusTarget = active !== null ? xs[active] : focusX;
      if (Number.isNaN(focusX) || still || (active !== null && focusAmount < 0.01)) {
        focusX = Number.isFinite(focusTarget) ? focusTarget : plot.left;
        focusVelocity = 0;
      } else {
        focusVelocity += (260 * (focusTarget - focusX) - 30 * focusVelocity) * dt;
        focusX += focusVelocity * dt;
      }
      const focusGoal = active !== null ? 1 : 0;
      focusAmount += (focusGoal - focusAmount) * (still ? 1 : 1 - Math.exp(-10 * dt));
      if (Math.abs(focusGoal - focusAmount) < 0.004) focusAmount = focusGoal;
      if (
        Math.abs(focusTarget - focusX) > 0.3 ||
        Math.abs(focusVelocity) > 2 ||
        focusAmount !== focusGoal
      )
        moving = true;

      // The liquid.
      const groups = stream ? Math.ceil((topIndex || 1) / LAYERS_PER_CANVAS) : 2;
      const liquid = mode === "liquid" && count > 1;
      const shift = (row: Float32Array) => row.map((y) => y + offset.y);
      canvasList.forEach((canvas, g) => {
        const renderer = surfaceFor(canvas);
        if (!renderer) return;
        const common = {
          theme: s.theme,
          x0: plot.left + offset.x,
          step: sampleStep,
          colours: [] as Rgb[][],
          tip: tip + offset.x,
          nose,
          focusX: focusX + offset.x,
          focus: 0,
          project: null,
        };
        const walls = {
          left: plot.left + offset.x,
          top: plot.top + offset.y,
          right: plot.right + offset.x,
          bottom: plot.bottom + offset.y,
        };
        if (!liquid || g >= groups)
          return renderer.draw({ ...common, plot: walls, surfaces: [], x0: 0, step: 1 });
        if (stream) {
          // This canvas's layers, poured onto the interface under them (the baseline for the
          // first eight). The pour itself is already in the interfaces: they meet in the middle.
          const k0 = g * LAYERS_PER_CANVAS,
            k1 = Math.min(topIndex, k0 + LAYERS_PER_CANVAS);
          return renderer.draw({
            ...common,
            plot: walls,
            floors: shift(poured[k0]),
            surfaces: poured.slice(k0 + 1, k1 + 1).map(shift),
            colours: s.colours.slice(k0, k1) as Rgb[][],
            nose: 0,
            focus: k1 === topIndex ? focusAmount : 0,
          });
        }
        // A threshold: above it rising from the threshold, below it hanging from it. Where the
        // line is on the other side the liquid has no height, and draws nothing.
        const above = g === 0;
        const line = interfaces[0];
        const row = new Float32Array(S);
        for (let j = 0; j < S; j++)
          row[j] = Number.isFinite(line[j])
            ? (above ? Math.min(line[j], level) : Math.max(line[j], level)) + offset.y
            : NaN;
        renderer.draw({
          ...common,
          plot: above
            ? { ...walls, bottom: level + offset.y }
            : { ...walls, top: level + offset.y },
          orientation: above ? "up" : "down",
          surfaces: [row],
          colours: [(s.colours[above ? 0 : 1] ?? []) as Rgb[]],
          focus: focusAmount,
        });
      });
      // Canvases that have gone (fewer layers) let go of their renderers.
      for (const [canvas, renderer] of surfaces)
        if (!canvasList.includes(canvas)) {
          renderer?.destroy();
          surfaces.delete(canvas);
        }

      // The crisp parts.
      const q = (role: string) => vector!.querySelector(`[data-role="${role}"]`);
      vector!.dataset.mode = mode;
      const gradientRight = Math.max(plot.left + 1, Math.min(plot.right, tip));
      vector!.querySelectorAll("[data-gradient]").forEach((node) => {
        attr(node, "x1", plot.left);
        attr(node, "x2", gradientRight);
      });
      const limit = entering ? tip : Infinity;
      vector!.querySelectorAll('[data-role="edge"]').forEach((node) => {
        const k = Number((node as SVGElement).dataset.layer);
        const row = poured[k];
        attr(node, "d", row && !line ? samplesPath(row, plot.left, sampleStep, limit) : "");
      });
      // Flat bodies: drawn only without WebGL or when forced flat.
      vector!.querySelectorAll('[data-role="body"]').forEach((node) => {
        const k = Number((node as SVGElement).dataset.layer);
        if (mode !== "flat" || count < 2) return attr(node, "d", "");
        if (stream) {
          if (!poured[k + 1]) return attr(node, "d", "");
          return attr(node, "d", bandPath(poured[k + 1], poured[k], plot.left, sampleStep));
        }
        const row = poured[0];
        const clipped = new Float32Array(S);
        if (k === 0) {
          for (let j = 0; j < S; j++) clipped[j] = Math.min(row[j], level);
          return attr(node, "d", bandPath(clipped, level, plot.left, sampleStep));
        }
        const flat = new Float32Array(S).fill(level);
        for (let j = 0; j < S; j++)
          clipped[j] = Number.isFinite(row[j]) ? Math.max(row[j], level) : NaN;
        for (let j = 0; j < S; j++) if (!Number.isFinite(row[j])) flat[j] = NaN;
        attr(node, "d", bandPath(flat, clipped, plot.left, sampleStep));
      });
      // Clips either side of the threshold, for the edge and the flat bodies.
      for (const [role, top, bottom] of [
        ["clip-above", -edge, level],
        ["clip-below", level, height + edge],
      ] as const) {
        const node = q(role);
        attr(node, "x", -edge);
        attr(node, "y", top);
        attr(node, "width", width + edge * 2);
        attr(node, "height", Math.max(0, bottom - top));
      }

      // Focus: the beam through the focused point (through the whole stream).
      const dark = s.theme === "dark";
      const topRow = line ? interfaces[topIndex] : poured[topIndex];
      const focusY = count ? sampledAt(topRow, plot.left, sampleStep, focusX) : NaN;
      const bottomY = stream ? sampledAt(poured[0], plot.left, sampleStep, focusX) : focusY;
      const focusTint = stream
        ? gradientAt(s.colours[topIndex - 1] ?? [], 0.5)
        : gradientAt(s.colours[focusY <= level ? 0 : 1] ?? [], 0.5);
      const tone = rgbCss(dark ? focusTint : mix(focusTint, INK, 0.35));
      const focused = focusAmount > 0.002 && Number.isFinite(focusY);
      const beam = q("beam");
      if (!line && focused) {
        const reach = BEAM_REACH * plotH;
        const y1 = Math.min(focusY, bottomY) - reach,
          y2 = Math.max(focusY, bottomY) + reach;
        const gradient = q("beam-gradient");
        attr(gradient, "y1", y1.toFixed(2));
        attr(gradient, "y2", y2.toFixed(2));
        gradient?.querySelectorAll("stop").forEach((stop) => attr(stop, "stop-color", tone));
        beam?.querySelectorAll<SVGRectElement>("rect").forEach((rect) => {
          const w = Number(rect.dataset.width);
          attr(rect, "x", (Math.round(focusX) - w / 2).toFixed(2));
          attr(rect, "y", y1.toFixed(2));
          attr(rect, "width", w);
          attr(rect, "height", (y2 - y1).toFixed(2));
        });
        attr(beam, "opacity", focusAmount.toFixed(3));
      } else attr(beam, "opacity", 0);

      // A threshold over a rate: two light lines, split exactly where they cross.
      if (light) {
        if (line && count > 1) {
          const split = splitPaths(interfaces[0], plot.left, sampleStep, level);
          const lines: LightLine[] = [
            {
              key: "above",
              path: split.above,
              colour: gradientAt(s.colours[0] ?? [], 0.5),
              width: 2,
            },
            {
              key: "below",
              path: split.below,
              colour: gradientAt(s.colours[1] ?? [], 0.5),
              width: 2,
            },
          ];
          light.draw({
            theme: s.theme,
            lines,
            focus: focused ? { x: focusX, y: focusY, colour: focusTint } : null,
            reveal: entering ? pour.front : 1,
            left: plot.left,
          });
          lineDrawn = true;
        } else if (lineDrawn) {
          light.draw({ theme: s.theme, lines: [] });
          lineDrawn = false;
        }
      }

      let newest = count - 1;
      while (newest > 0 && !Number.isFinite(points[topIndex]?.[newest])) newest--;
      vector!.dataset.entering = String(entering);
      root!.dataset.running = String(moving);
      shared.onFrame?.({
        width,
        height,
        plot,
        xs,
        points,
        samples: poured,
        from: plot.left,
        step: sampleStep,
        top: {
          samples: poured[topIndex] ?? new Float32Array(0),
          from: plot.left,
          step: sampleStep,
        },
        reached,
        entering,
        level,
        focus: focused ? { x: focusX, y: focusY, amount: focusAmount } : null,
        latest:
          !entering && count > 0 && Number.isFinite(points[topIndex]?.[newest])
            ? { x: xs[newest], y: points[topIndex][newest] }
            : null,
        line,
      });
      // It loops only on screen once entered (about a third visible); else it holds this frame.
      if (moving && !still && presence.running) raf = requestAnimationFrame(step);
      else last = 0;
    }
    function wake() {
      if (!raf) raf = requestAnimationFrame(step);
    }
    /** Draws a frame now (print, export). */
    function redraw() {
      cancelAnimationFrame(raf);
      raf = 0;
      step(performance.now());
    }
    shared.wake = wake;
    shared.pointer = (x, y, time, type) => {
      const s = shared.scene;
      const plotW = Math.max(1, width - s.insets.left - s.insets.right),
        plotH = Math.max(1, height - s.insets.top - s.insets.bottom);
      const mx = ((x - s.insets.left) / plotW) * MODEL_WIDTH,
        my = ((y - s.insets.top) / plotH) * MODEL_HEIGHT;
      pour.rush();
      if (!reduced && s.mode !== "line")
        ripple.inspect(mx, my, pointerSpeed(x, y, plotW, plotH, time, type));
      wake();
    };
    // The speed is the pointer's own motion on screen: a scroll carries the chart under a still
    // pointer, which must not ripple the liquid.
    let previous: { x: number; y: number; time: number } | null = null;
    function pointerSpeed(
      localX: number,
      localY: number,
      plotW: number,
      plotH: number,
      time: number,
      type: string,
    ) {
      const r = root!.getBoundingClientRect();
      const x = localX + r.left,
        y = localY + r.top;
      const speed =
        previous && type !== "touch"
          ? Math.hypot(
              ((x - previous.x) / plotW) * MODEL_WIDTH,
              ((y - previous.y) / plotH) * MODEL_HEIGHT,
            ) / Math.max(8, time - previous.time)
          : 0;
      previous = { x, y, time };
      return speed;
    }
    shared.release = () => {
      previous = null;
      ripple.release();
      wake();
    };
    wake();
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      presence.stop();
      media.removeEventListener("change", onMotion);
      for (const renderer of surfaces.values()) renderer?.destroy();
      shared.wake = () => {};
      shared.pointer = () => {};
      shared.release = () => {};
    };
    // The canvases live as long as the component; scenes reach them through `live`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const canvasRef = useCallback(
    (index: number) => (element: HTMLCanvasElement | null) => {
      canvases.current[index] = element;
      live.current.wake();
    },
    [],
  );
  const [input] = useState(() => ({
    pointer: (x: number, y: number, time: number, type: string) =>
      live.current.pointer(x, y, time, type),
    release: () => live.current.release(),
  }));
  return { box, canvasRef, lineCanvas, svg, available, ...input };
}
