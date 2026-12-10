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
  projectionX,
  rgbCss,
  sampleCount,
  sampleCurve,
  sampledAt,
  samplesPath,
  xPositions,
  type AreaMode,
} from "./layout";
import {
  legacyAreaSurface,
  SampledAreaMotion,
  sampledBoundaryAt,
  sampledAnchorAt,
  sampledBoundaryPath,
  sampledBandPath,
  type AreaSampledInput,
} from "./sampled-boundaries";
import {
  MODEL_HEIGHT,
  MODEL_WIDTH,
  Pour,
  Ripple,
  ripplePins,
  Springs,
} from "@/components/liquid-charts/liquid/pour/liquid-motion";
import { createLiquidRenderer, type LiquidRenderer } from "@/components/liquid-charts/liquid/pour/liquid-renderer";
import { createLightLines, type LightLine } from "@/components/liquid-charts/liquid/core/light-lines";
import type { Insets, Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { chartPresence } from "@/components/liquid-charts/liquid/core/presence";
import type { Rgb, Theme } from "@/components/liquid-charts/liquid/core/colour";
import { clamp } from "@/components/liquid-charts/liquid/core/geometry";
import { useEffect, useRef, useState } from "react";

/** Everything the engine draws, refreshed on every render. Values are in value units. */
export type AreaScene = {
  theme: Theme;
  /** What the style rules chose; without WebGL a liquid draws flat. */
  mode: AreaMode;
  insets: Insets;
  /** `[layer][point]` tops of each layer, bottom layer first (NaN in gaps). */
  tops: readonly (readonly number[])[];
  /** Optional supplied geometry; original anchors alone drive the springs and ripples. */
  sampled?: AreaSampledInput;
  domain: readonly [number, number];
  /** Times for a time axis, or null for evenly spread categories. */
  times: readonly number[] | null;
  /** Colour stops per layer for the theme. */
  colours: readonly (readonly Rgb[])[];
  /** The first projected point, or null. */
  projectedFrom: number | null;
  active: number | null;
  /** A range band in value units, NaN where unknown. */
  range: { lo: readonly number[]; hi: readonly number[] } | null;
  replay: number;
  /** The values an adapter laid this px data out from (`AreaChart`'s `valuesKey`), or none. */
  valuesKey?: string;
};

/** Whether a scene's new data is the same values on a new layout: an adapter whose data is already
 * laid out in px names the values it laid them out from, and a resize changes every px and none of
 * those. Never without a name: a native chart's data are its values, and its own resize changes
 * only the layout they are drawn on. */
export function relaidOut(previous: string | undefined, next: string | undefined) {
  return next !== undefined && next === previous;
}

/** Where things are this frame, for labels and the tooltip. Frame px. */
export type AreaFrame = {
  width: number;
  height: number;
  plot: Rect;
  xs: number[];
  /** `[layer][point]`: each surface's y at each point now (NaN where missing or not yet poured). */
  points: number[][];
  /** The top surface's samples now. */
  top: { samples: Float32Array; from: number; step: number };
  /** Exact material geometry when supplied; `top` remains the legacy chrome grid. */
  sampled?: {
    xs: readonly number[];
    tops: readonly Float32Array[];
    baselines: readonly Float32Array[];
  };
  /** Px up to which the surface is exactly the data (the pour's progress). */
  reached: number;
  entering: boolean;
  floor: number;
  /** Where focus is now (gliding between points) and how present it is, or null. */
  focus: { x: number; y: number; amount: number } | null;
  /** The newest point of the top series, once drawn, or null. */
  latest: { x: number; y: number } | null;
  /** True when the data is drawn as a line (through the light-line material). */
  line: boolean;
  /** Current material colour per layer at the gliding focus. */
  tints?: readonly string[];
};

const attr = (node: Element | null | undefined, name: string, value: string | number) => {
  if (!node) return;
  const next = String(value);
  if (node.getAttribute(name) !== next) node.setAttribute(name, next);
};
/** Interior interfaces of a stack move a little less than its top. */
const INTERIOR_RIPPLE = 0.55;
/** The coat the liquid leaves on the glass when its surface falls: the most px it reaches above
 * the surface, and how fast it drains (px/s), as in the core's LiquidField. */
const COAT_MAX = 40,
  COAT_DRAIN = 14;
const INK: Rgb = [0.08, 0.08, 0.08];
/** The focus beam fades out within this share of the plot's height above and below the point. */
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
 * The liquid area's engine: one canvas fed from the page's shared WebGL context, an SVG of crisp
 * parts (edges, the focus beam, a range band, a projection seam, and flat bodies when there is no
 * WebGL), and a canvas of the core's light lines for data drawn as a line. It pours on entrance,
 * ripples towards the pointer, springs between data and glides its focus, drawing only while
 * something moves, and hands every frame's geometry to `onFrame` so labels and the tooltip ride the
 * surface. Focus is shown by the material, never by markers: the surface flares round the focused
 * x, and a faint beam of light passes through the point.
 *
 * The canvas reaches `bleed` px past the frame on every side so the bloom can fade, and sits on a
 * whole device pixel at a whole number of CSS px, so its backing store maps 1:1 to the screen.
 */
export function useLiquidArea({
  scene,
  onFrame,
  onPaint,
  bleed = 24,
}: {
  scene: AreaScene;
  onFrame?: (frame: AreaFrame) => void;
  onPaint?: (painted: boolean) => void;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const lineCanvas = useRef<HTMLCanvasElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const [available, setAvailable] = useState(true);
  const live = useRef({
    scene,
    onFrame,
    onPaint,
    wake: () => {},
    pointer: (() => {}) as (x: number, y: number, time: number, type: string) => void,
    release: () => {},
  });

  useEffect(() => {
    live.current.scene = scene;
    live.current.onFrame = onFrame;
    live.current.onPaint = onPaint;
    live.current.wake();
  });

  useEffect(() => {
    const surface = canvas.current,
      root = box.current,
      vector = svg.current;
    if (!surface || !root || !vector) return;
    const shared = live.current;
    // Sampled input pours two scenes on one canvas (a signed boundary), so a restored context
    // repaints through the loop; a native chart keeps the renderer's own repaint.
    const renderer: LiquidRenderer | null = createLiquidRenderer(surface, {
      onRestore: () => {
        if (live.current.scene.sampled) wake();
      },
    });
    if (!renderer) setAvailable(false);
    const light = lineCanvas.current ? createLightLines(lineCanvas.current) : null;
    let lineDrawn = false;
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    let reduced = media.matches;
    const edge = bleed;
    let width = 0,
      height = 0,
      canvasWidth = 0,
      canvasHeight = 0;
    const offset = { x: edge, y: edge };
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
      surface.style.left = `${-offset.x}px`;
      surface.style.top = `${-offset.y}px`;
      renderer?.resize(canvasWidth, canvasHeight);
      light?.resize(width, height);
      lineDrawn = true;
      wake();
    });
    observer.observe(root);
    const presence = chartPresence(root, () => wake(), { redraw });

    const springs = new Springs();
    const baselineSprings = new Springs();
    let sampledMotion = new SampledAreaMotion();
    const ripple = new Ripple();
    let pour = new Pour();
    let replayed = shared.scene.replay;
    let tops = shared.scene.tops;
    springs.set(tops);
    let baselines = shared.scene.sampled?.baselines ?? [];
    baselineSprings.set(baselines);
    let laidOut = shared.scene.valuesKey;
    let sampledFrom = shared.scene.sampled;
    if (reduced) pour.finish();
    let dataMoving = false;
    let focusX = NaN,
      focusVelocity = 0,
      focusAmount = 0;
    // The pointer's last place on screen (not in the chart): a scroll carries the chart under a
    // still pointer, which must not ripple the liquid.
    let pointerAt: { x: number; y: number; time: number; type: string } | null = null;
    let pinsKey = "";
    let wasEntering = !reduced;
    let raf = 0,
      last = 0;
    let samples: Float32Array[] = [];
    let upload: Float32Array[] = [];
    let poured: Float32Array[] = [];
    // The coat: per sample, how high (px above the floor) the liquid has wetted the glass, and
    // how far that reaches above the surface now. It stays where the surface was when the surface
    // falls (a ripple's trough, data going down) and drains unevenly.
    let wet = new Float32Array(0);
    let coat = new Float32Array(0);

    const onMotion = () => {
      reduced = media.matches;
      if (reduced) {
        pour.finish();
        ripple.settle();
        springs.settle();
        baselineSprings.settle();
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
      if (s.replay !== replayed) {
        replayed = s.replay;
        pour = new Pour();
        ripple.settle();
        springs.settle();
        baselineSprings.settle();
        wet.fill(0);
        coat.fill(0);
        if (still) pour.finish();
      }
      // An adapter's px data changed under the same values (`valuesKey`) is a resize: the liquid
      // lands on the new layout at once, as this chart's values stay put when its own box resizes.
      // The key compared is the one the current data were laid out from, so it moves only with the
      // data: a host can name its new values a frame before it moves their px (an animated
      // update), and that move is new data.
      const nextBaselines = s.sampled?.baselines ?? [];
      const topsChanged = !sameGrid(s.tops, tops),
        baselinesChanged = !sameGrid(nextBaselines, baselines);
      const relayout = relaidOut(laidOut, s.valuesKey);
      if (topsChanged || baselinesChanged) laidOut = s.valuesKey;
      let relaid = false;
      if (topsChanged) {
        tops = s.tops;
        springs.set(tops);
        if (relayout) {
          springs.settle();
          relaid = true;
        } else {
          pour.rush();
          dataMoving = true;
          if (still) springs.settle();
        }
      }

      if (baselinesChanged) {
        baselines = nextBaselines;
        baselineSprings.set(baselines);
        if (relayout) {
          baselineSprings.settle();
          relaid = true;
        } else {
          pour.rush();
          dataMoving = true;
          if (still) baselineSprings.settle();
        }
      }
      if (relayout && s.sampled !== sampledFrom) {
        // A fresh motion has no earlier outline to blend from.
        sampledMotion = new SampledAreaMotion();
        relaid = true;
      }
      sampledFrom = s.sampled;
      if (relaid) {
        // Nothing moved, so nothing splashes when it settles and no coat drains down the glass.
        dataMoving = false;
        wet.fill(0);
        coat.fill(0);
      }

      // Geometry for this size.
      const plot: Rect = {
        left: s.insets.left,
        top: s.insets.top,
        right: Math.max(s.insets.left + 1, width - s.insets.right),
        bottom: Math.max(s.insets.top + 1, height - s.insets.bottom),
      };
      const plotW = plot.right - plot.left,
        plotH = plot.bottom - plot.top;
      const [d0, d1] = s.domain;
      // Values beyond a fixed domain are drawn at its edge, never over the axes or the header.
      const valueY = (v: number) =>
        Number.isFinite(v)
          ? clamp(plot.bottom - ((v - d0) / (d1 - d0 || 1)) * plotH, plot.top, plot.bottom)
          : NaN;
      const floor = clamp(valueY(Math.max(d0, Math.min(0, d1))), plot.top, plot.bottom);
      const layers = s.tops.length;
      const count = layers ? s.tops[0].length : 0;
      const xs = s.sampled
        ? s.sampled.anchors.map((x) => plot.left + x * plotW)
        : xPositions(count, plot.left, plot.right, s.times);
      const uniformCount = sampleCount(plotW);
      const sampleStep = plotW / (uniformCount - 1);
      const mode: AreaMode = s.mode === "liquid" && !renderer ? "flat" : s.mode;
      const line = mode === "line";

      // Motion.
      let moving = false;
      if (!still) {
        // The pour runs only on screen, once the chart is about a third visible.
        if (pour.active && presence.running) moving = pour.step(dt) || moving;
        const topMoving = springs.step(dt, d1 - d0);
        const baseMoving = s.sampled ? baselineSprings.step(dt, d1 - d0) : false;
        const springing = topMoving || baseMoving;
        if (dataMoving && !springing) {
          dataMoving = false;
          if (mode !== "line") ripple.kick(-0.7);
        }
        moving = springing || moving;
      } else {
        pour.finish();
        springs.settle();
        baselineSprings.settle();
        dataMoving = false;
      }
      const key = xs.map((x) => ((x - plot.left) / plotW).toFixed(4)).join();
      if (key !== pinsKey) {
        pinsKey = key;
        ripple.setPins(ripplePins(xs.map((x) => (x - plot.left) / plotW)));
      }

      const explicit = s.sampled
        ? sampledMotion.frame(
            s.sampled,
            plot,
            valueY,
            springs.values,
            baselineSprings.values,
            dt,
            still,
          )
        : null;
      if (explicit) moving = sampledMotion.moving || moving;
      const materialXs = explicit?.xs;
      const S = materialXs?.length ?? uniformCount;
      const at = (row: Float32Array, x: number) =>
        materialXs
          ? sampledBoundaryAt(materialXs, row, x)
          : sampledAt(row, plot.left, sampleStep, x);
      const xAt = (j: number) => materialXs?.[j] ?? plot.left + sampleStep * j;
      const baseAt = (k: number, j: number) => explicit?.baselines[k][j] ?? floor;
      // Legacy charts keep their monotone curve and uniform sample grid.
      if (samples.length !== layers || samples[0]?.length !== S) {
        samples = Array.from({ length: layers }, () => new Float32Array(S));
        upload = Array.from({ length: layers }, () => new Float32Array(S));
        poured = Array.from({ length: layers }, () => new Float32Array(S));
      }
      for (let k = 0; k < layers; k++) {
        if (explicit) samples[k].set(explicit.tops[k]);
        else {
          legacyAreaSurface(xs, springs.values[k], valueY, plot.left, plot.right, S, samples[k]);
        }
      }
      const top = layers - 1;
      if (layers && !line && !still) {
        const surfaceModel = (node: number) => {
          const x = plot.left + (node / (ripple.nodes - 1)) * plotW;
          const y = at(samples[top], x);
          return Number.isFinite(y) ? ((y - plot.top) / plotH) * MODEL_HEIGHT : MODEL_HEIGHT;
        };
        moving = ripple.step(dt, surfaceModel) || moving;
        if (!ripple.still) {
          const scale = plotH / MODEL_HEIGHT;
          for (let j = 0; j < S; j++) {
            const offset =
              ripple.offsetAt(materialXs ? (xAt(j) - plot.left) / plotW : j / (S - 1)) * scale;
            if (!offset) continue;
            for (let k = top; k >= 0; k--) {
              const y = samples[k][j];
              if (!Number.isFinite(y)) continue;
              let next = y + offset * (k === top ? 1 : INTERIOR_RIPPLE);
              if (k < top && Number.isFinite(samples[k + 1][j]))
                next = Math.max(next, samples[k + 1][j]);
              const base = baseAt(k, j);
              samples[k][j] =
                explicit && explicit.tops[k][j] > base
                  ? Math.max(next, base)
                  : Math.min(next, base);
            }
          }
        }
      }

      // The coat: wetted glass stays where the surface was and drains in uneven runs.
      if (wet.length !== S) {
        wet = new Float32Array(S);
        coat = new Float32Array(S);
      }
      let coated = false;
      if (layers && !line && !still) {
        for (let j = 0; j < S; j++) {
          const y = samples[top][j];
          const h = Number.isFinite(y) ? Math.abs(baseAt(top, j) - y) : 0;
          const runs = 0.6 + 0.8 * Math.abs(Math.sin(j * 0.37 + 1.3) * Math.cos(j * 0.11));
          wet[j] = pour.active
            ? h
            : Math.max(h, Math.min(wet[j], h + COAT_MAX) - COAT_DRAIN * runs * dt);
          coat[j] = wet[j] - h > 0.3 ? wet[j] - h : 0;
          if (coat[j] > 0) coated = true;
        }
        if (coated) moving = true;
      } else coat.fill(0);

      // The pour.
      const entering = pour.active;
      const tip = entering ? plot.left + pour.front * plotW : plot.right + 1;
      const nose = entering ? pour.nose * plotW : 0;
      const reached = entering ? plot.left + pour.settled * plotW : Infinity;
      for (let k = 0; k < layers; k++)
        for (let j = 0; j < S; j++) {
          const x = xAt(j);
          poured[k][j] = entering
            ? pourY(samples[k][j], x, tip, nose, baseAt(0, j))
            : samples[k][j];
        }
      const points = Array.from({ length: layers }, (_, k) =>
        xs.map((x, i) => {
          if (!Number.isFinite(springs.values[k][i])) return NaN;
          if (x > reached + 0.5 && entering) return NaN;
          const y = materialXs
            ? sampledAnchorAt(materialXs, samples[k], x, valueY(springs.values[k][i]))
            : at(samples[k], x);
          return Number.isFinite(y) ? y : valueY(springs.values[k][i]);
        }),
      );

      // Focus: the light glides between points and fades in and out.
      const active =
        !presence.staticGlass &&
        s.active !== null &&
        s.active >= 0 &&
        s.active < count &&
        xs[s.active] <= reached + 0.5
          ? s.active
          : null;
      const focusTarget = active !== null ? xs[active] : focusX;
      // A new layout keeps the light on its reading: it moves with the point, not after it.
      if (Number.isNaN(focusX) || still || relaid || (active !== null && focusAmount < 0.01)) {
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

      const project = projectionX(xs, s.projectedFrom);
      const topColours = s.colours[top] ?? [];
      // The liquid.
      let painted = false;
      if (renderer) {
        if (mode === "liquid" && layers && count > 1) {
          for (let k = 0; k < layers; k++)
            for (let j = 0; j < S; j++) upload[k][j] = samples[k][j] + offset.y;
          const draw = {
            theme: s.theme,
            plot: {
              left: plot.left + offset.x,
              top: plot.top + offset.y,
              right: plot.right + offset.x,
              bottom: (explicit ? plot.bottom : floor) + offset.y,
            },
            surfaces: upload,
            xs: materialXs?.map((x) => x + offset.x),
            floors: explicit?.baselines[0].map((y) => y + offset.y),
            coat: coated ? coat : null,
            x0: plot.left + offset.x,
            step: sampleStep,
            colours: s.colours,
            tip: tip + offset.x,
            nose,
            focusX: focusX + offset.x,
            focus: focusAmount,
            // Everything projected etches the whole body; none leaves it clear.
            project:
              project === null ? null : project <= plot.left + 0.5 ? -1e6 : project + offset.x,
          };
          // Only a caller that reports paint asks the renderer to confirm the draw.
          const verify = !!shared.onPaint;
          painted = renderer.draw(draw, verify ? { verify } : undefined);
          // A signed single boundary uses the existing downward material as well.
          // Each orientation clips at its own floor; no new material or clock.
          if (explicit && layers === 1 && samples[0].some((y, j) => y > explicit.baselines[0][j]))
            painted =
              renderer.draw({ ...draw, orientation: "down", coat: null }, { keep: true, verify }) &&
              painted;
        } else
          renderer.draw({
            theme: s.theme,
            plot,
            surfaces: [],
            x0: 0,
            step: 1,
            colours: [],
            tip: 0,
            nose: 0,
            focusX: 0,
            focus: 0,
            project: null,
          });
      }

      // The crisp parts.
      const q = (role: string) => vector!.querySelector(`[data-role="${role}"]`);
      const all = (role: string) => vector!.querySelectorAll(`[data-role="${role}"]`);
      vector!.dataset.mode = mode;
      const gradientRight = Math.max(plot.left + 1, Math.min(plot.right, tip));
      vector!.querySelectorAll("[data-gradient]").forEach((node) => {
        attr(node, "x1", plot.left);
        attr(node, "x2", gradientRight);
      });
      const pourTip = entering ? { x: tip, floor } : null;
      all("edge").forEach((node) => {
        const k = Number((node as SVGElement).dataset.layer);
        const row = poured[k];
        if (!row) return attr(node, "d", "");
        let d = materialXs
          ? sampledBoundaryPath(materialXs, row, entering ? tip : Infinity)
          : samplesPath(row, plot.left, sampleStep, entering ? tip : Infinity);
        if (!explicit && entering && k === top && d) d += `L${tip.toFixed(2)} ${floor.toFixed(2)}`;
        attr(node, "d", d);
      });
      const topEdge =
        vector!.querySelector(`[data-role="edge"][data-layer="${top}"]`)?.getAttribute("d") ?? "";
      for (const role of ["core", "spot", "glint"]) attr(q(role), "d", topEdge);
      vector!.querySelectorAll('[data-role="body"], [data-role="body-etch"]').forEach((node) => {
        const k = Number((node as SVGElement).dataset.layer);
        if (mode !== "flat" || !poured[k]) return attr(node, "d", "");
        attr(
          node,
          "d",
          materialXs && explicit
            ? sampledBandPath(
                materialXs,
                poured[k],
                k ? poured[k - 1] : explicit.baselines[0],
                entering ? tip : Infinity,
              )
            : bandPath(poured[k], k === 0 ? floor : poured[k - 1], plot.left, sampleStep, pourTip),
        );
      });
      // Clips: the actual stretch, the projected one, and the depth mask over the plot.
      const projectAt = project ?? plot.right + edge;
      for (const [role, from, to] of [
        ["clip-actual", -edge, projectAt],
        ["clip-projected", projectAt, width + edge],
      ] as const) {
        const node = q(role);
        attr(node, "x", from);
        attr(node, "y", -edge);
        attr(node, "width", Math.max(0, to - from));
        attr(node, "height", height + edge * 2);
      }
      const mask = q("depth-rect");
      attr(mask, "x", plot.left - 2);
      attr(mask, "y", plot.top - edge);
      attr(mask, "width", plotW + 4);
      attr(mask, "height", (explicit ? plot.bottom : floor) - plot.top + edge);
      // The projection's seam: a fine line from the surface to the floor.
      const seam = q("seam");
      const seamY = project !== null && layers ? at(poured[top], project) : NaN;
      if (project !== null && project > plot.left + 0.5 && Number.isFinite(seamY)) {
        attr(seam, "x1", project);
        attr(seam, "x2", project);
        attr(seam, "y1", seamY + 2);
        attr(seam, "y2", explicit ? at(explicit.baselines[0], project) : floor);
        attr(seam, "opacity", 1);
      } else attr(seam, "opacity", 0);

      // A range band: translucent and flat.
      const band = q("range"),
        bandEdges = q("range-edge");
      if (s.range && count > 1) {
        const lo = sampleCurve(
          monotoneCurve(xs, s.range.lo.map(valueY)),
          plot.left,
          plot.right,
          uniformCount,
        );
        const hi = sampleCurve(
          monotoneCurve(xs, s.range.hi.map(valueY)),
          plot.left,
          plot.right,
          uniformCount,
        );
        if (entering)
          for (let j = 0; j < uniformCount; j++)
            if (plot.left + sampleStep * j > reached) lo[j] = hi[j] = NaN;
        attr(band, "d", bandPath(hi, lo, plot.left, sampleStep));
        attr(
          bandEdges,
          "d",
          samplesPath(hi, plot.left, sampleStep) + samplesPath(lo, plot.left, sampleStep),
        );
      } else {
        attr(band, "d", "");
        attr(bandEdges, "d", "");
      }

      if (wasEntering && !entering && !still) {
        const glint = q("glint") as SVGElement | null;
        if (glint) glint.dataset.glint = glint.dataset.glint === "a" ? "b" : "a";
      }
      wasEntering = entering;

      // Focus, shown by the material: the surface flares round the focused x (in the shader, and
      // as a soft brighter stretch of the edge), and a faint beam of light passes through the point,
      // fading within a third of the plot above and below. No beads, rings or guide lines.
      const dark = s.theme === "dark";
      const focusY = layers
        ? materialXs && active !== null && Math.abs(focusX - xs[active]) < 1e-6
          ? points[top][active]
          : at(line ? samples[top] : poured[top], focusX)
        : NaN;
      const focusTint = gradientAt(
        topColours,
        clamp((focusX - plot.left) / Math.max(1, Math.min(plot.right, tip) - plot.left), 0, 1),
      );
      const tone = rgbCss(dark ? focusTint : mix(focusTint, INK, 0.35));
      const focused = focusAmount > 0.002 && Number.isFinite(focusY);
      let newest = count - 1;
      while (newest > 0 && !Number.isFinite(points[top]?.[newest])) newest--;
      const latestPoint =
        !entering && count > 0 && Number.isFinite(points[top]?.[newest])
          ? { x: xs[newest], y: points[top][newest] }
          : null;
      const beam = q("beam");
      if (!line && focused) {
        const reach = BEAM_REACH * plotH;
        const gradient = q("beam-gradient");
        attr(gradient, "y1", (focusY - reach).toFixed(2));
        attr(gradient, "y2", (focusY + reach).toFixed(2));
        gradient?.querySelectorAll("stop").forEach((stop) => attr(stop, "stop-color", tone));
        beam?.querySelectorAll<SVGRectElement>("rect").forEach((rect) => {
          const w = Number(rect.dataset.width);
          attr(rect, "x", (Math.round(focusX) - w / 2).toFixed(2));
          attr(rect, "y", (focusY - reach).toFixed(2));
          attr(rect, "width", w);
          attr(rect, "height", (reach * 2).toFixed(2));
        });
        attr(beam, "opacity", focusAmount.toFixed(3));
      } else attr(beam, "opacity", 0);
      const spot = q("spot");
      if (!line && focused) {
        const spotGradient = q("spot-gradient");
        attr(spotGradient, "x1", (focusX - 66).toFixed(2));
        attr(spotGradient, "x2", (focusX + 66).toFixed(2));
        spotGradient
          ?.querySelectorAll("stop")
          .forEach((stop) => attr(stop, "stop-color", dark ? "#fff" : tone));
        attr(spot, "opacity", focusAmount.toFixed(3));
      } else attr(spot, "opacity", 0);

      // Data drawn as a line goes through the core's light-line material, with its own focus flare
      // and beam, and its latest stretch burning a little brighter.
      if (light) {
        if (line && layers && count > 1) {
          const lines: LightLine[] = s.tops.map((_, k) => {
            let end = count - 1;
            while (end > 0 && !Number.isFinite(springs.values[k][end])) end--;
            return {
              key: String(k),
              path: materialXs
                ? sampledBoundaryPath(materialXs, samples[k])
                : samplesPath(samples[k], plot.left, sampleStep),
              colour: gradientAt(s.colours[k] ?? [], 0.5),
              width: 2,
              tip: xs[end],
              wake: layers === 1,
            };
          });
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

      vector!.dataset.entering = String(entering);
      vector!.dataset.displacement = Math.max(0, ...ripple.offsets.map(Math.abs)).toFixed(2);
      root!.dataset.running = String(moving);
      // A paint receipt is separate from geometry publication. Flat SVG paths
      // were written above; liquid confirms its actual canvas copy succeeded.
      shared.onPaint?.(mode === "flat" ? all("body").length > 0 : line ? lineDrawn : painted);
      shared.onFrame?.({
        width,
        height,
        plot,
        xs,
        points,
        top: {
          samples:
            materialXs && poured[top]
              ? Float32Array.from({ length: uniformCount }, (_, i) =>
                  at(poured[top], plot.left + i * sampleStep),
                )
              : (poured[top] ?? new Float32Array(0)),
          from: plot.left,
          step: sampleStep,
        },
        ...(explicit
          ? {
              sampled: {
                xs: explicit.xs,
                tops: poured,
                baselines: explicit.baselines.map((row, k) => (k ? poured[k - 1] : row)),
              },
            }
          : {}),
        reached,
        entering,
        floor,
        focus: focused ? { x: focusX, y: focusY, amount: focusAmount } : null,
        latest: latestPoint,
        line,
        tints: s.colours.map((stops) =>
          rgbCss(
            gradientAt(
              stops,
              clamp(
                (focusX - plot.left) / Math.max(1, Math.min(plot.right, tip) - plot.left),
                0,
                1,
              ),
            ),
          ),
        ),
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
    shared.pointer = (localX, localY, time, type) => {
      const s = shared.scene;
      const plotW = Math.max(1, width - s.insets.left - s.insets.right),
        plotH = Math.max(1, height - s.insets.top - s.insets.bottom);
      const mx = ((localX - s.insets.left) / plotW) * MODEL_WIDTH,
        my = ((localY - s.insets.top) / plotH) * MODEL_HEIGHT;
      const r = root.getBoundingClientRect();
      const x = localX + r.left,
        y = localY + r.top;
      const previous = pointerAt;
      const elapsed = previous ? Math.max(8, time - previous.time) : 0;
      const speed =
        previous && type !== "touch"
          ? Math.hypot(
              ((x - previous.x) / plotW) * MODEL_WIDTH,
              ((y - previous.y) / plotH) * MODEL_HEIGHT,
            ) / elapsed
          : 0;
      pointerAt = { x, y, time, type };
      pour.rush();
      if (!reduced && s.mode !== "line") ripple.inspect(mx, my, speed);
      wake();
    };
    shared.release = () => {
      pointerAt = null;
      ripple.release();
      wake();
    };
    wake();
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      presence.stop();
      media.removeEventListener("change", onMotion);
      renderer?.destroy();
      shared.wake = () => {};
      shared.pointer = () => {};
      shared.release = () => {};
    };
    // The canvas lives as long as the component; scenes reach it through `live`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Stable for the component's life: they reach the running engine through `live`.
  const [input] = useState(() => ({
    pointer: (x: number, y: number, time: number, type: string) =>
      live.current.pointer(x, y, time, type),
    release: () => live.current.release(),
  }));
  return { box, canvas, lineCanvas, svg, available, ...input };
}
