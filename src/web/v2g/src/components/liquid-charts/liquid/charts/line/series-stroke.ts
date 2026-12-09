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
"use client";

/**
 * The line family's stroke material, in one place. Every series the family draws (LineChart's
 * lines, focused or dim, its comparison and forecast, and the Sparkline) goes through a
 * `SeriesMaterial`. The mark layer owns geometry and motion; this file owns how a stroke looks.
 * Nothing circular sits on a line: focus and the latest reading are shown by the light itself.
 *
 * - `light` (the default, style rule 3): the core's light pipes (`drawLightLines`). Each frame the
 *   layer hands over every series, then the frame is painted once, so crossing lines add up. The
 *   stretch up to the pointer burns brighter (scrub), a forecast is dashed light, a single series
 *   casts a short wake, the latest stretch burns a little brighter (tip), and the focused line
 *   flares round the focused point with a faint beam through it. One canvas over the plot, whole
 *   CSS px on a whole device pixel, with a bleed so the bloom fades instead of stopping at the
 *   plot's edge.
 * - `flat`: plain SVG strokes (the fallback where a 2D canvas isn't available, or when forced):
 *   the series' tint mixed towards graphite out of focus, quieter past the pointer, dashed for a
 *   forecast, thinner and dashed for a comparison.
 */

import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import { GRAPHITE, mixRgb, type Rgb, type Theme } from "@/components/liquid-charts/liquid/core/colour";
import { drawLightLines, type LightLine } from "@/components/liquid-charts/liquid/core/light-lines";

/** Graphite for lines out of focus, per theme: the core's (the flat twin of smoked glass). */
export { GRAPHITE };
/** How strong a flat line is past the pointer while scrubbing. */
export const QUIET = 0.42;
const DASH = "5 5";
const COMPARE_DASH = "3 4";
const SVG = "http://www.w3.org/2000/svg";
/** Px the light canvas reaches past the frame on every side, so bloom fades out. */
const BLEED = 18;
let clipSequence = 0;

export type SeriesMaterialKind = "light" | "flat";

/** `clip-path` values for the four parts of a split flat line, and the entrance alone. */
export type SeriesClips = {
  solidLit: string;
  solidQuiet: string;
  dashedLit: string;
  dashedQuiet: string;
  reveal: string;
};

/** One series this frame. */
export type SeriesState = {
  /** `guess`: a reader's drawn line, dashed along its whole length (draw your guess). */
  role: "series" | "compare" | "guess";
  /** The series' colour from its config. */
  tint: Rgb;
  /** 1 lit in its tint, 0 out of focus; eased by the layer. */
  tone: number;
  /** Stroke width, px. */
  width: number;
  /** The series in focus. */
  focused: boolean;
  /** Frame x where its values turn into forecast, or null. */
  forecastFrom: number | null;
  /** Frame x of its latest reading (its last stretch burns a little brighter), or null. */
  tip: number | null;
  /** A short wake of light beneath it (single-series charts only). */
  wake: boolean;
  /** Exact series-paint clips, excluding the native focus beam. */
  clips?: LightLine["clips"];
};

/** The frame every series is painted into. */
export type SeriesScene = {
  theme: Theme;
  /** Where the entrance starts, frame px, and how far it has drawn, 0–1. */
  left: number;
  entrance: number;
  /** Frame x of the pointer while scrubbing, or null. */
  scrub: number | null;
  /** The focused point, where the light flares. */
  focus: { x: number; y: number; tint: Rgb } | null;
};

export type SeriesMaterial = {
  readonly kind: SeriesMaterialKind;
  /** The plot box's size and page position (for snapping the canvas to device pixels). */
  resize: (box: { width: number; height: number; left: number; top: number }) => void;
  /** Adds one series to this frame (in stacking order: the last draws on top). */
  draw: (key: string, d: string, state: SeriesState) => void;
  /** Paints the frame, then starts the next one. */
  paint: (scene: SeriesScene) => void;
  destroy: () => void;
};

/** A series' colour as CSS: its tint mixed towards graphite as it leaves focus. */
export function seriesInk(tint: Rgb, tone: number, theme: Theme): string {
  const [r, g, b] = mixRgb(GRAPHITE[theme], tint, tone);
  return `rgb(${Math.round(r * 255)} ${Math.round(g * 255)} ${Math.round(b * 255)})`;
}

const set = (element: Element, attributes: Record<string, string | number>) => {
  for (const name in attributes) element.setAttribute(name, String(attributes[name]));
};

/**
 * The material for one chart. `root` is the plot box (the canvas goes in it), `under` the SVG group
 * flat strokes go in (above the layer's bands), `clips` the flat line's split clips. Light falls
 * back to flat where a 2D canvas can't be had.
 */
export function createSeriesMaterial(
  root: HTMLElement,
  under: SVGGElement,
  clips: SeriesClips,
  kind: SeriesMaterialKind = "light",
): SeriesMaterial {
  const canvas = kind === "light" ? document.createElement("canvas") : null;
  const ctx = canvas?.getContext("2d") ?? null;
  const mode: SeriesMaterialKind = ctx ? "light" : "flat";
  if (canvas && ctx) {
    Object.assign(canvas.style, { position: "absolute", pointerEvents: "none" });
    canvas.setAttribute("aria-hidden", "true");
    // Named for exports: light can't be expressed in SVG, so an SVG embeds it as an image.
    canvas.dataset.material = "light";
    root.appendChild(canvas);
  }
  let width = 0,
    height = 0,
    ratio = 1;
  const offset = { x: BLEED, y: BLEED };
  let frame: { key: string; d: string; state: SeriesState }[] = [];
  type FlatStroke = {
    group: SVGGElement;
    copies: SVGPathElement[];
    clipSignature?: string;
    clipRoot?: SVGGElement;
    clipDefs?: SVGDefsElement;
  };
  const flat = new Map<string, FlatStroke>();

  function flatStroke(key: string, role: SeriesState["role"]) {
    let stroke = flat.get(key);
    if (stroke) return stroke;
    const group = document.createElementNS(SVG, "g");
    under.appendChild(group);
    const kinds =
      role === "compare" || role === "guess"
        ? (["reveal"] as const)
        : (["solidLit", "solidQuiet", "dashedLit", "dashedQuiet"] as const);
    const copies = kinds.map((part) => {
      const path = document.createElementNS(SVG, "path");
      set(path, {
        fill: "none",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
        "clip-path": clips[part],
      });
      group.appendChild(path);
      return path;
    });
    stroke = { group, copies };
    flat.set(key, stroke);
    return stroke;
  }

  function flatClips(stroke: FlatStroke, values: LightLine["clips"]) {
    if (!values?.length && !stroke.clipRoot) return;
    const signature = JSON.stringify(values ?? []);
    if (stroke.clipSignature === signature) return;
    stroke.clipRoot?.remove();
    stroke.clipDefs?.remove();
    stroke.clipRoot = undefined;
    stroke.clipDefs = undefined;
    stroke.clipSignature = signature;
    let parent = stroke.group;
    if (values?.length) {
      const defs = document.createElementNS(SVG, "defs");
      stroke.group.appendChild(defs);
      stroke.clipDefs = defs;
      for (const value of values) {
        const id = `liquid-line-series-clip-${++clipSequence}`;
        const clip = document.createElementNS(SVG, "clipPath");
        set(clip, { id, clipPathUnits: "userSpaceOnUse" });
        const path = document.createElementNS(SVG, "path");
        set(path, {
          d: value.path,
          transform: `matrix(${value.matrix.join(" ")})`,
          "clip-rule": value.fillRule,
          "fill-rule": value.fillRule,
        });
        clip.appendChild(path);
        defs.appendChild(clip);
        const group = document.createElementNS(SVG, "g");
        set(group, { "clip-path": `url(#${id})` });
        parent.appendChild(group);
        stroke.clipRoot ??= group;
        parent = group;
      }
    }
    for (const path of stroke.copies) parent.appendChild(path);
  }

  return {
    kind: mode,
    resize(box) {
      width = box.width;
      height = box.height;
      if (!canvas || !ctx) return;
      ratio = pixelRatio(2);
      // A whole number of CSS px, on a whole device pixel, or the browser resamples the canvas.
      const fraction = (value: number) => ((((value * ratio) % 1) + 1) % 1) / ratio;
      offset.x = BLEED + fraction(box.left);
      offset.y = BLEED + fraction(box.top);
      const w = Math.ceil(width + offset.x + BLEED),
        h = Math.ceil(height + offset.y + BLEED);
      canvas.width = Math.max(1, Math.round(w * ratio));
      canvas.height = Math.max(1, Math.round(h * ratio));
      canvas.style.width = `${w}px`;
      canvas.style.height = `${h}px`;
      canvas.style.left = `${-offset.x}px`;
      canvas.style.top = `${-offset.y}px`;
    },
    draw(key, d, state) {
      frame.push({ key, d, state });
    },
    paint(scene) {
      const seen = new Set(frame.map((item) => item.key));
      if (mode === "light" && ctx && canvas) {
        const lines: LightLine[] = frame.map(({ key, d, state }) => ({
          key,
          path: d,
          colour: state.tint,
          width: state.width,
          // A comparison is quiet dashed light from the plot's start; out of focus is dim.
          state:
            state.role === "compare" || state.tone < 0.5
              ? "dim"
              : state.focused
                ? "focus"
                : "normal",
          // A comparison and a guess are dashed light from end to end.
          forecastFrom: state.role === "series" ? (state.forecastFrom ?? undefined) : -BLEED,
          wake: state.wake && state.role === "series",
          tip: state.role === "series" ? (state.tip ?? undefined) : undefined,
          clips: state.clips,
        }));
        ctx.setTransform(1, 0, 0, 1, 0, 0);
        ctx.clearRect(0, 0, canvas.width, canvas.height);
        ctx.setTransform(ratio, 0, 0, ratio, offset.x * ratio, offset.y * ratio);
        drawLightLines(ctx, {
          theme: scene.theme,
          lines,
          width,
          height,
          scrub: scene.scrub,
          focus: scene.focus
            ? { x: scene.focus.x, y: scene.focus.y, colour: scene.focus.tint }
            : null,
          reveal: scene.entrance,
          left: scene.left,
        });
      } else {
        frame.forEach(({ key, d, state }, i) => {
          const stroke = flatStroke(key, state.role);
          flatClips(stroke, state.clips);
          const ink = seriesInk(state.tint, state.tone, scene.theme);
          stroke.copies.forEach((path, k) =>
            set(path, {
              d,
              stroke: ink,
              "stroke-width":
                state.role === "compare" ? Math.max(1.25, state.width - 0.5) : state.width,
              "stroke-dasharray":
                state.role === "compare"
                  ? COMPARE_DASH
                  : state.role === "guess" || k >= 2
                    ? DASH
                    : "none",
              opacity:
                state.role === "compare"
                  ? 0.62
                  : state.role === "guess"
                    ? 0.62 + 0.38 * state.tone
                    : k === 1 || k === 3
                      ? QUIET
                      : k === 2
                        ? 0.92
                        : 1,
            }),
          );
          // Stack in frame order, so the line in focus sits on top.
          if (under.children[i] !== stroke.group)
            under.insertBefore(stroke.group, under.children[i] ?? null);
        });
      }
      for (const [key, stroke] of flat)
        if (!seen.has(key)) {
          stroke.group.remove();
          flat.delete(key);
        }
      frame = [];
    },
    destroy() {
      canvas?.remove();
      for (const stroke of flat.values()) stroke.group.remove();
    },
  };
}

/**
 * Moves a marker (the core `FocusMarker`) onto a line: translated to its centre, shown or hidden
 * through `data-visible`. The first move after it was hidden skips the marker's own transition, so
 * it appears in place instead of sliding in from the corner. A hidden marker is left alone (it
 * fades out where it was): writing to it every frame forced a layout per frame for nothing.
 */
export function placeMarker(
  element: HTMLElement | null | undefined,
  point: { x: number; y: number | null } | null | undefined,
  show: boolean,
) {
  if (!element) return false;
  const visible = !!point && point.y !== null && show;
  if (visible) {
    const appearing = element.dataset.visible !== "true";
    if (appearing) element.style.transition = "none";
    element.style.transform = `translate(${point.x}px, ${point.y}px)`;
    if (appearing) {
      element.getBoundingClientRect();
      element.style.transition = "";
    }
  }
  if (element.dataset.visible !== String(visible)) element.dataset.visible = String(visible);
  return visible;
}
