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
  clamp,
  drawLightLines,
  GRAPHITE,
  mixRgb,
  type LightFocus,
  type LightLine,
  type Rgb,
  type Theme,
} from "@/components/liquid-charts/liquid/core";
import { chartPresence, frameDelta, sizeCanvas, substeps } from "@/components/liquid-charts/liquid/core/presence";
import { createLiquidRenderer, Pour, Springs, type LiquidRenderer } from "@/components/liquid-charts/liquid/pour";
import { useEffect, useRef, useState } from "react";
import { pouredHeight, surfaceAt } from "./layout";

/**
 * Distribution shapes poured through the core's liquid renderer, each in place on one visible
 * canvas (the renderer composites every pour onto it through the canvas's own blend mode, alpha
 * and clip):
 * - a density or a ridge: up from its baseline;
 * - a violin: about its spine with the renderer's `mirror`, turned to rise sideways
 *   (`orientation: "right"`) for violins that stand up, the pour rising from the bottom like a
 *   vessel filling. The light's floor sits a little past the spine (`spineDepth`), so the body is
 *   still liquid where the two halves meet rather than fading to nothing there.
 * Where a density thins to nothing the renderer draws nothing, not even a bloom; where the data
 * meets a bound it ends there.
 *
 * Shapes spring between data, pour on entrance (each after its own delay), fade between their tint
 * and graphite, and flare at the focused value. Each one's crisp edge is stroked in its draw order,
 * so a ridge in front covers the ridge behind; `edge: "light"` draws it with the core's light lines
 * instead. Without WebGL the same shapes are filled flat.
 */

export type LiquidShape = {
  key: string;
  /** The plot axis the values run along: `x` (left to right) or `y` (bottom to top). */
  axis: "x" | "y";
  /** Frame px of the first and last sample along that axis. */
  from: number;
  to: number;
  /** Frame px of the floor across the axis (a baseline, or a violin's spine). */
  base: number;
  /** Densities at evenly spaced samples from `from` to `to`, in any unit. */
  values: readonly number[];
  /** Px of height per unit of `values`. */
  scale: number;
  /** Rises on both sides of the floor (a violin); otherwise up (axis x) or right (axis y). */
  mirror?: boolean;
  tint: Rgb;
  /** 1 lit in its tint, 0 graphite (out of focus). Default 1. */
  lit?: number;
  /** Frame px along the axis where the surface flares, or null. */
  focus?: number | null;
  /** Seconds after the entrance starts that this shape begins to pour. */
  delay?: number;
  /** The surface's edge: a crisp liquid edge (default), the core's light line, or none. */
  edge?: "liquid" | "light" | "none";
  /** Erase what is behind this shape's body first, so a ridge in front covers the one behind. */
  occlude?: boolean;
  /** A stretch along the axis (frame px) drawn full; the rest of the body is quieter. */
  shade?: { from: number; to: number } | null;
  /** For a mirrored shape: how far past the spine the floor sits, as a share of its tallest point. */
  depth?: number;
  /** A faint hairline along the floor (ridgeline baselines). */
  baseline?: boolean;
};

/** A shape as drawn this frame, for labels, markers and the tooltip. */
export type ShapeFrame = {
  key: string;
  /** The surface's height above the floor at a frame px along the axis, as drawn now (sprung and
   * poured). */
  heightAt: (px: number) => number;
  /** Frame px along the axis up to which the surface is exactly the data (Infinity once poured). */
  reached: number;
  entering: boolean;
};

export type LiquidFrame = { width: number; height: number; shapes: Map<string, ShapeFrame> };

const WHITE: Rgb = [1, 1, 1];
const INK: Rgb = [0.08, 0.08, 0.08];
/** Room above the tallest point for the bloom, px. */
const BLOOM = 20;
/** The liquid fades into the renderer's walls; this much room past each end keeps the data clear
 * of them. */
const WALL = 40;
const rgba = ([r, g, b]: Rgb, a: number) =>
  `rgba(${Math.round(r * 255)}, ${Math.round(g * 255)}, ${Math.round(b * 255)}, ${a})`;

type ShapeState = {
  springs: Springs;
  target: readonly number[];
  tone: number;
  focusAmount: number;
  focusAt: number;
  focusVelocity: number;
  pour: Pour;
};

/**
 * The engine. `layout` returns the shapes for the frame's size, every frame while anything moves;
 * `onFrame` gets where each one is drawn. `blend: "overlay"` mixes overlapping shapes as light on
 * dark cards and as ink on light ones (density overlays); `normal` stacks them.
 */
export function useLiquidShapes({
  theme,
  layout,
  onFrame,
  replay = 0,
  blend = "normal",
  flat = false,
  bleed = 24,
}: {
  theme: Theme;
  layout: (width: number, height: number) => LiquidShape[];
  onFrame?: (frame: LiquidFrame) => void;
  replay?: number;
  blend?: "normal" | "overlay";
  /** Fill the shapes flat (forced, or a choice the style rules made) instead of pouring liquid. */
  flat?: boolean;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const lineCanvas = useRef<HTMLCanvasElement>(null);
  const [available, setAvailable] = useState(true);
  const live = useRef({ theme, layout, onFrame, replay, blend, flat, wake: () => {} });

  useEffect(() => {
    Object.assign(live.current, { theme, layout, onFrame, replay, blend, flat });
    live.current.wake();
  });

  useEffect(() => {
    const surface = canvas.current,
      root = box.current,
      lines = lineCanvas.current;
    const ctx = surface?.getContext("2d");
    if (!surface || !root || !ctx) return;
    const shared = live.current;
    // The renderer keeps this canvas's last frame while the GPU context is lost; on the restore
    // it asks for a repaint of every pour.
    const renderer: LiquidRenderer | null = createLiquidRenderer(surface, {
      onRestore: () => wake(),
    });
    if (!renderer) setAvailable(false);
    const lineCtx = lines?.getContext("2d") ?? null;
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduced = media.matches;
    const edge = bleed;
    let width = 0,
      height = 0,
      cssWidth = 0,
      cssHeight = 0,
      ratio = 1;
    const offset = { x: edge, y: edge };
    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      const dpr = pixelRatio();
      ratio = Math.min(2, dpr);
      const fraction = (value: number) => ((((value * dpr) % 1) + 1) % 1) / dpr;
      width = r.width;
      height = r.height;
      offset.x = edge + fraction(r.left);
      offset.y = edge + fraction(r.top);
      cssWidth = Math.ceil(width + offset.x + edge);
      cssHeight = Math.ceil(height + offset.y + edge);
      if (renderer) renderer.resize(cssWidth, cssHeight);
      else {
        surface.width = Math.round(cssWidth * ratio);
        surface.height = Math.round(cssHeight * ratio);
        surface.style.width = `${cssWidth}px`;
        surface.style.height = `${cssHeight}px`;
      }
      surface.style.left = `${-offset.x}px`;
      surface.style.top = `${-offset.y}px`;
      if (lines) {
        // The lines hold their picture too while the frame is held for a lost context.
        sizeCanvas(
          lines,
          Math.max(1, Math.round(Math.ceil(width) * ratio)),
          Math.max(1, Math.round(Math.ceil(height) * ratio)),
          !!renderer?.lost,
        );
        lines.style.width = `${Math.ceil(width)}px`;
        lines.style.height = `${Math.ceil(height)}px`;
      }
      // Redrawn at once: the resize cleared both canvases, and a frame later would show them blank.
      redraw();
    });
    observer.observe(root);
    // Drawn only near the screen, looping only on it; the shapes pour once the chart is a third in
    // view, on a clock held while it is away.
    const presence = chartPresence(root, () => wake(), { redraw });

    const states = new Map<string, ShapeState>();
    let replayed = shared.replay;
    let start = presence.clock(performance.now());
    let raf = 0,
      last = 0,
      linesDrawn = false;

    const onMotion = () => {
      reduced = media.matches;
      wake();
    };
    media.addEventListener("change", onMotion);

    function stateFor(shape: LiquidShape) {
      let state = states.get(shape.key);
      if (!state) {
        const springs = new Springs();
        springs.set([shape.values]);
        state = {
          springs,
          target: shape.values,
          tone: shape.lit ?? 1,
          focusAmount: 0,
          focusAt: shape.focus ?? NaN,
          focusVelocity: 0,
          pour: new Pour(),
        };
        if (reduced) state.pour.finish();
        states.set(shape.key, state);
      }
      return state;
    }

    const same = (a: readonly number[], b: readonly number[]) => {
      if (a === b) return true;
      if (a.length !== b.length) return false;
      for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
      return true;
    };

    function step(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
      if (!presence.active) {
        last = 0;
        return;
      }
      // While the context is lost the pours can't be drawn, and the 2D overlays (occlusion,
      // edges, baselines) would pile up on the kept picture: hold the whole last frame until the
      // restore asks for a repaint.
      if (renderer && !shared.flat && renderer.lost) {
        last = 0;
        return;
      }
      const now = presence.clock(frameTime);
      // The real time since the last frame. Past a quarter second the motion lands at its end
      // (a pour once it has started), and a settled frame (print, export) lands all of it.
      const { dt, snap } = frameDelta(now, last);
      last = now;
      const s = shared;
      if (s.replay !== replayed) {
        replayed = s.replay;
        start = now;
        for (const state of states.values()) {
          state.pour = new Pour();
          state.springs.settle();
          if (reduced) state.pour.finish();
        }
      }
      const elapsed = (now - start) / 1000;
      const dark = s.theme === "dark";
      const shapes = s.layout(width, height);
      const seen = new Set<string>();
      let moving = false;

      ctx!.setTransform(1, 0, 0, 1, 0, 0);
      ctx!.globalCompositeOperation = "source-over";
      ctx!.globalAlpha = 1;
      ctx!.clearRect(0, 0, surface!.width, surface!.height);

      const r = ratio;
      const sized = shapes.map((shape) => {
        const state = stateFor(shape);
        seen.add(shape.key);
        if (!same(state.target, shape.values)) {
          state.target = shape.values;
          state.springs.set([shape.values]);
          state.pour.rush();
          if (reduced) state.springs.settle();
        }
        let peak = 0;
        for (const v of state.springs.target[0] ?? [])
          if (Number.isFinite(v)) peak = Math.max(peak, v);
        for (const v of state.springs.values[0] ?? [])
          if (Number.isFinite(v)) peak = Math.max(peak, v);
        const tallest = Math.max(1, peak * shape.scale);
        const length = Math.abs(shape.to - shape.from);
        return { shape, state, tallest, length, peak };
      });

      const frames = new Map<string, ShapeFrame>();
      const lightLines: LightLine[] = [];
      let lightFocus: LightFocus | null = null;
      const overlay = s.blend === "overlay";

      for (const { shape, state, tallest, length, peak } of sized) {
        const n = shape.values.length;
        // Motion.
        const launched = elapsed > (shape.delay ?? 0) + 0.15;
        if (reduced || presence.settling || (snap && launched)) {
          state.pour.finish();
          state.springs.settle();
          state.tone = shape.lit ?? 1;
        } else {
          if (launched && state.pour.active) moving = state.pour.step(dt) || moving;
          else if (state.pour.active) moving = true;
          moving = state.springs.step(dt, peak || 1e-12) || moving;
          const lit = shape.lit ?? 1;
          state.tone += (lit - state.tone) * (1 - Math.exp(-10 * dt));
          if (Math.abs(lit - state.tone) < 0.004) state.tone = lit;
          else moving = true;
        }
        const focusGoal = shape.focus !== null && shape.focus !== undefined ? 1 : 0;
        if (focusGoal) {
          const target = shape.focus as number;
          if (
            !Number.isFinite(state.focusAt) ||
            reduced ||
            snap ||
            presence.settling ||
            state.focusAmount < 0.01
          ) {
            state.focusAt = target;
            state.focusVelocity = 0;
          } else {
            for (let k = 0, n = substeps(dt); k < n; k++) {
              state.focusVelocity +=
                (260 * (target - state.focusAt) - 30 * state.focusVelocity) * (dt / n);
              state.focusAt += state.focusVelocity * (dt / n);
            }
            if (Math.abs(target - state.focusAt) > 0.3 || Math.abs(state.focusVelocity) > 2)
              moving = true;
          }
        }
        state.focusAmount +=
          (focusGoal - state.focusAmount) *
          (reduced || snap || presence.settling ? 1 : 1 - Math.exp(-10 * dt));
        if (Math.abs(focusGoal - state.focusAmount) < 0.004) state.focusAmount = focusGoal;
        else moving = true;

        const values = state.springs.values[0] ?? [];
        const heights = new Float32Array(n);
        for (let i = 0; i < n; i++)
          heights[i] = Number.isFinite(values[i]) ? Math.max(0, values[i] * shape.scale) : 0;
        const step = n > 1 ? length / (n - 1) : 1;
        const entering = state.pour.active;
        const tipU = entering ? state.pour.front * length : length + 1;
        const nose = entering ? state.pour.nose * length : 0;
        const reachedU = entering ? state.pour.settled * length : Infinity;
        const upward = shape.axis === "y";
        // The light's floor past a mirrored spine, as the renderer sets it (from the drawn heights).
        let drawnPeak = 0;
        for (let i = 0; i < n; i++) drawnPeak = Math.max(drawnPeak, heights[i]);
        const ext = shape.mirror ? (shape.depth ?? 0.6) * drawnPeak : 0;
        const colour = mixRgb(GRAPHITE[s.theme], shape.tint, state.tone);
        /** Frame px along the axis → u from the first sample. */
        const uOf = (px: number) => (upward ? shape.from - px : px - shape.from);
        const pxOf = (u: number) => (upward ? shape.from - u : shape.from + u);
        const heightAtU = (u: number) => {
          if (u < -0.5 || u > length + 0.5 || n < 2) return 0;
          const h = Math.max(0, surfaceAt(heights, clamp(u, 0, length) / step));
          return pouredHeight(h, u, tipU, nose, ext);
        };
        frames.set(shape.key, {
          key: shape.key,
          heightAt: (px) => heightAtU(uOf(px)),
          reached: reachedU === Infinity ? Infinity : pxOf(reachedU),
          entering,
        });
        if (n < 2 || (entering && tipU <= 0)) continue;

        // The surface, sampled every 2 px along the axis for edges and silhouettes.
        const drawTo = Math.min(length, tipU);
        const count = Math.max(2, Math.ceil(drawTo / 2) + 1);
        const us = new Float32Array(count),
          hs = new Float32Array(count);
        for (let k = 0; k < count; k++) {
          const u = (drawTo * k) / (count - 1);
          us[k] = u;
          hs[k] = heightAtU(u);
        }
        /** Frame point for (u, height) on one side (+1, or −1 for the mirror). */
        const point = (u: number, h: number, side: 1 | -1): [number, number] =>
          upward
            ? [shape.base + side * h, shape.from - u]
            : [shape.from + u, shape.base - side * h];
        const sides: (1 | -1)[] = shape.mirror ? [1, -1] : [1];
        const silhouette = (side: 1 | -1) => {
          const path = new Path2D();
          const [x0, y0] = point(0, 0, side);
          path.moveTo(x0 + offset.x, y0 + offset.y);
          for (let k = 0; k < count; k++) {
            const [x, y] = point(us[k], hs[k], side);
            path.lineTo(x + offset.x, y + offset.y);
          }
          const [x1, y1] = point(drawTo, 0, side);
          path.lineTo(x1 + offset.x, y1 + offset.y);
          path.closePath();
          return path;
        };

        ctx!.setTransform(r, 0, 0, r, 0, 0);
        if (shape.occlude) {
          ctx!.save();
          ctx!.globalCompositeOperation = "destination-out";
          ctx!.fillStyle = "rgba(0,0,0,0.94)";
          for (const side of sides) ctx!.fill(silhouette(side));
          ctx!.restore();
        }
        if (shape.baseline) {
          const [bx0, by0] = point(-6, 0, 1);
          const [bx1, by1] = point(length + 6, 0, 1);
          ctx!.strokeStyle = rgba(dark ? colour : mixRgb(colour, INK, 0.2), dark ? 0.22 : 0.28);
          ctx!.lineWidth = 1;
          ctx!.beginPath();
          ctx!.moveTo(bx0 + offset.x, by0 + offset.y + (upward ? 0 : 0.5));
          ctx!.lineTo(bx1 + offset.x, by1 + offset.y + (upward ? 0 : 0.5));
          ctx!.stroke();
        }

        ctx!.globalCompositeOperation = overlay ? (dark ? "screen" : "multiply") : "source-over";
        const shade = shape.shade;
        const paintBody = (alpha: number, clip: [number, number] | null) => {
          ctx!.save();
          if (clip) {
            ctx!.setTransform(r, 0, 0, r, 0, 0);
            const [a, b] = clip;
            const lo = Math.min(a, b),
              hi = Math.max(a, b);
            ctx!.beginPath();
            if (upward) ctx!.rect(-1e4, lo + offset.y, 2e4, hi - lo);
            else ctx!.rect(lo + offset.x, -1e4, hi - lo, 2e4);
            ctx!.clip();
          }
          ctx!.globalAlpha = alpha;
          if (renderer && !s.flat)
            composite(shape, heights, step, length, tallest, colour, state, tipU, nose);
          else flatBody(colour, sides.map(silhouette), shape, tallest);
          ctx!.restore();
        };
        if (shade) {
          const a = pxOf(0),
            b = pxOf(length);
          const lo = Math.min(shade.from, shade.to),
            hi = Math.max(shade.from, shade.to);
          const [start, end] = upward ? [b, a] : [a, b];
          paintBody(0.42, [start - WALL, lo]);
          paintBody(0.42, [hi, end + WALL]);
          paintBody(1, [lo, hi]);
        } else paintBody(1, null);
        ctx!.globalCompositeOperation = "source-over";
        ctx!.setTransform(r, 0, 0, r, 0, 0);

        // Seams where the shading starts and stops: fine dotted hairlines from floor to surface.
        if (shade) {
          ctx!.save();
          ctx!.setLineDash([1, 3]);
          ctx!.lineWidth = 1;
          ctx!.strokeStyle = rgba(dark ? mixRgb(colour, WHITE, 0.5) : colour, 0.7);
          for (const px of [shade.from, shade.to]) {
            const u = uOf(px);
            const h = heightAtU(u);
            if (h < 2) continue;
            for (const side of sides) {
              const [xa, ya] = point(u, 0, side);
              const [xb, yb] = point(u, h - 1.5, side);
              ctx!.beginPath();
              if (upward) {
                const y = Math.round(ya + offset.y) + 0.5;
                ctx!.moveTo(xa + offset.x, y);
                ctx!.lineTo(xb + offset.x, y);
              } else {
                const x = Math.round(xa + offset.x) + 0.5;
                ctx!.moveTo(x, ya + offset.y);
                ctx!.lineTo(x, yb + offset.y);
              }
              ctx!.stroke();
            }
          }
          ctx!.restore();
        }

        // The edge.
        const edgeKind = shape.edge ?? "liquid";
        const runs = (side: 1 | -1) => {
          const path = new Path2D();
          let open = false;
          let svg = "";
          for (let k = 0; k < count; k++) {
            if (hs[k] < 0.75) {
              open = false;
              continue;
            }
            const [x, y] = point(us[k], hs[k], side);
            if (!open) {
              path.moveTo(x + offset.x, y + offset.y);
              svg += `M${x.toFixed(2)} ${y.toFixed(2)}`;
              open = true;
            } else {
              path.lineTo(x + offset.x, y + offset.y);
              svg += `L${x.toFixed(2)} ${y.toFixed(2)}`;
            }
          }
          return { path, svg };
        };
        if (edgeKind === "liquid") {
          const lit = state.tone;
          ctx!.save();
          ctx!.lineJoin = "round";
          ctx!.lineCap = "round";
          for (const side of sides) {
            const { path } = runs(side);
            ctx!.strokeStyle = rgba(
              dark ? mixRgb(colour, WHITE, 0.55) : mixRgb(colour, INK, 0.12),
              dark ? 0.32 + 0.63 * lit : 0.45 + 0.5 * lit,
            );
            ctx!.lineWidth = 1.5;
            ctx!.stroke(path);
            if (dark) {
              ctx!.strokeStyle = rgba(WHITE, 0.4 * lit);
              ctx!.lineWidth = 0.7;
              ctx!.stroke(path);
            }
          }
          ctx!.restore();
        } else if (edgeKind === "light") {
          const svg = sides.map((side) => runs(side).svg).join("");
          if (svg)
            lightLines.push({
              key: shape.key,
              path: svg,
              colour,
              width: 1.8,
              presence: 0.36 + 0.64 * state.tone,
            });
          if (state.focusAmount > 0.3 && Number.isFinite(state.focusAt) && !lightFocus) {
            const u = uOf(state.focusAt);
            const [fx, fy] = point(u, heightAtU(u), 1);
            lightFocus = { x: fx, y: fy, colour };
          }
        }
      }

      // Light lines on their own canvas, over the liquid.
      if (lineCtx && lines) {
        if (lightLines.length) {
          lineCtx.setTransform(r, 0, 0, r, 0, 0);
          drawLightLines(lineCtx, {
            theme: s.theme,
            lines: lightLines,
            width: Math.ceil(width),
            height: Math.ceil(height),
            focus: lightFocus,
          });
          linesDrawn = true;
        } else if (linesDrawn) {
          lineCtx.setTransform(1, 0, 0, 1, 0, 0);
          lineCtx.clearRect(0, 0, lines.width, lines.height);
          linesDrawn = false;
        }
      }

      for (const key of states.keys()) if (!seen.has(key)) states.delete(key);
      root!.dataset.running = String(moving);
      s.onFrame?.({ width, height, shapes: frames });
      if (moving && !reduced && presence.running) raf = requestAnimationFrame(step);
      else last = 0;
    }

    /** Pours one shape in place onto the visible canvas, through its current blend mode, alpha
     * and clip. */
    function composite(
      shape: LiquidShape,
      heights: Float32Array,
      step: number,
      length: number,
      tallest: number,
      colour: Rgb,
      state: ShapeState,
      tipU: number,
      nose: number,
    ) {
      const n = heights.length;
      const upward = shape.axis === "y";
      // Along the run (canvas px): from the first sample, up the canvas for violins that stand.
      const dir = upward ? -1 : 1;
      const from = shape.from + (upward ? offset.y : offset.x);
      const base = shape.base + (upward ? offset.x : offset.y);
      const surface = new Float32Array(n);
      for (let i = 0; i < n; i++) surface[i] = upward ? base + heights[i] : base - heights[i];
      const end = from + dir * length;
      const lo = Math.min(from, end),
        hi = Math.max(from, end);
      // Room for the bloom across the run, and on the far side of a mirrored spine.
      const reach = tallest + BLOOM + 4;
      const behind = shape.mirror ? reach : 2;
      const plot = upward
        ? { left: base, right: base + reach, top: lo - WALL, bottom: hi + WALL }
        : { left: lo - WALL, right: hi + WALL, top: base - reach, bottom: base };
      const region = upward
        ? { left: base - behind, right: base + reach, top: lo - BLOOM, bottom: hi + BLOOM }
        : { left: lo - BLOOM, right: hi + BLOOM, top: base - reach, bottom: base + behind };
      const focusU =
        state.focusAmount > 0.002 && Number.isFinite(state.focusAt)
          ? upward
            ? shape.from - state.focusAt
            : state.focusAt - shape.from
          : 0;
      renderer!.draw(
        {
          theme: shared.theme,
          plot,
          orientation: upward ? "right" : "up",
          mirror: shape.mirror,
          spineDepth: shape.depth ?? 0.6,
          surfaces: [surface],
          x0: from,
          step: dir * step,
          colours: [[colour]],
          tip: from + dir * Math.min(tipU, length + 1),
          nose,
          focusX: from + dir * focusU,
          focus: state.focusAmount,
          project: null,
        },
        { keep: true, region },
      );
    }

    /** Without WebGL: the body filled flat, its colour fading towards the floor. */
    function flatBody(colour: Rgb, paths: Path2D[], shape: LiquidShape, tallest: number) {
      const dark = shared.theme === "dark";
      const upward = shape.axis === "y";
      const strong = dark ? 0.5 : 0.36,
        weak = dark ? 0.08 : 0.06;
      paths.forEach((path, i) => {
        const side = i === 0 ? 1 : -1;
        const base = shape.base + (upward ? offset.x : offset.y);
        const gradient = upward
          ? ctx!.createLinearGradient(base + side * tallest, 0, base, 0)
          : ctx!.createLinearGradient(0, base - side * tallest, 0, base);
        gradient.addColorStop(0, rgba(colour, strong));
        gradient.addColorStop(1, rgba(colour, shape.mirror ? strong * 0.55 : weak));
        ctx!.save();
        ctx!.setTransform(ratio, 0, 0, ratio, 0, 0);
        ctx!.fillStyle = gradient;
        ctx!.fill(path);
        ctx!.restore();
      });
    }

    function wake() {
      if (!raf) raf = requestAnimationFrame(step);
    }
    /** Draws a frame now: after a resize, and for print and export. */
    function redraw() {
      cancelAnimationFrame(raf);
      raf = 0;
      step(performance.now());
    }
    shared.wake = wake;
    wake();
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      presence.stop();
      media.removeEventListener("change", onMotion);
      renderer?.destroy();
      shared.wake = () => {};
    };
    // The canvases live as long as the component; everything else reaches it through `live`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { box, canvas, lineCanvas, available };
}
