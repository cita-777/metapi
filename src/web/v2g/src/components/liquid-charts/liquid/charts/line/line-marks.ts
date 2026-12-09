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
 * The line family's mark layer: lines drawn imperatively (light pipes by default, style rule 3) so
 * they can spring and draw in without React rendering every frame.
 *
 * Each line is one path, drawn by the stroke material (`series-stroke.ts`) under clips that split
 * it (see `lineClips`): actual values up to the pointer at full strength, past the pointer quieter
 * (scrubbing), and forecast values dashed, lit or quiet the same way. The layer owns geometry and
 * motion; the material owns how a stroke looks, so it can be swapped in one place. Points spring in frame px between data updates (keyed by their
 * x label, so a sliding window scrolls rather than jumps), lines ease between their tint and
 * graphite when focus moves, and the whole layer draws in from the left on entrance. `onFrame`
 * receives the current geometry every frame so markers, labels and the tooltip ride the lines.
 * It draws only while something moves.
 */

import {
  bandPath,
  drawProgress,
  lineClips,
  linePath,
  loneMarks,
  springStep,
  type Interval,
  type LineCurve,
  type Spring,
} from "./layout";
import {
  createSeriesMaterial,
  seriesInk,
  type SeriesMaterial,
  type SeriesMaterialKind,
} from "./series-stroke";
import { chartPresence, frameDelta, substeps } from "@/components/liquid-charts/liquid/core/presence";
import type { LightLineClip } from "@/components/liquid-charts/liquid/core/light-lines";
import type { Rgb, Theme } from "@/components/liquid-charts/liquid/core/colour";
import type { Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { useEffect, useRef } from "react";

const SVG = "http://www.w3.org/2000/svg";
let layers = 0;

export type LinePoint = { id: string; x: number; y: number | null };

/** Where one line should be, in frame px, for the plot's current size. */
export type LineTarget = {
  key: string;
  colour: Rgb;
  /** Stroke width, px. */
  width: number;
  /** 1 lit in its tint, 0 graphite (out of focus). Changes ease. */
  lit: number;
  /** A comparison (a previous period): one quiet dashed copy, never split by focus or forecast. */
  compare?: boolean;
  /** A reader's guess (draw your guess): dashed light along its whole length, lit until the truth
   * is revealed. */
  guess?: boolean;
  /** Follow the targets exactly (a line being drawn by hand), instead of springing. */
  snap?: boolean;
  /** The series in focus. */
  focused?: boolean;
  /** Frame px of its latest reading: its last stretch burns a little brighter. */
  tip?: number | null;
  /** A short wake of light beneath it (single-series charts). */
  wake?: boolean;
  /** Exact series-paint clips in frame px; excludes the native focus beam. */
  clips?: readonly LightLineClip[];
  points: readonly LinePoint[];
};

/** A translucent band between two edges (a confidence interval), in its series' tint. */
export type BandTarget = {
  key: string;
  colour: Rgb;
  lit: number;
  points: readonly { id: string; x: number; lower: number | null; upper: number | null }[];
};

export type LineScene = {
  plot: Rect;
  lines: readonly LineTarget[];
  bands?: readonly BandTarget[];
  /** Frame px where values turn into forecast (dashed), or null. */
  forecastX?: number | null;
  /** Frame px of the focused point: lines are lit up to it and quieter after it. Null for none. */
  focusX?: number | null;
  /** The focused reading, where the light flares: a line's key and a point index. */
  focus?: { key: string; index: number } | null;
  curve?: LineCurve;
  /** Follow the targets exactly this frame (the chart is springing its own domain, as a brushed
   * view does), instead of springing every point towards them. */
  snap?: boolean;
  /** Clip the lines to this rect (a zoomed view, whose lines run past the plot while its
   * domains spring), or null. */
  clip?: { left: number; right: number; top: number; bottom: number } | null;
};

/** A line as drawn this frame: its springing points and eased tone. */
export type LineFrameLine = { key: string; tone: number; points: LinePoint[] };
export type LineFrame = {
  plot: Rect;
  /** How far the entrance has drawn, frame px: marks right of it are not drawn yet. */
  reveal: number;
  /** The entrance's progress, 0–1. */
  entrance: number;
  lines: LineFrameLine[];
  /** The material actually drawing (light falls back to flat without a 2D canvas). */
  material: SeriesMaterialKind;
};

type PointState = { x: Spring; y: Spring };
type BandState = { x: Spring; lower: Spring; upper: Spring };

export function useLineMarks({
  theme,
  scene,
  onFrame,
  replay = 0,
  material = "light",
}: {
  theme: Theme;
  scene: (width: number, height: number) => LineScene;
  onFrame?: (frame: LineFrame, width: number, height: number) => void;
  /** Change to replay the draw-in. */
  replay?: number;
  /** The stroke material, read on mount (`series-stroke.ts`). */
  material?: SeriesMaterialKind;
}) {
  const box = useRef<HTMLDivElement>(null);
  const svg = useRef<SVGSVGElement>(null);
  const live = useRef({ theme, scene, onFrame, replay, material, wake: () => {} });

  useEffect(() => {
    Object.assign(live.current, { theme, scene, onFrame, replay });
    live.current.wake();
  });

  useEffect(() => {
    const root = box.current,
      surface = svg.current;
    if (!root || !surface) return;
    const shared = live.current;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const id = `liquid-line-${++layers}`;
    let width = 0,
      height = 0,
      drawnWidth = 0,
      drawnHeight = 0;

    const set = (element: Element, attributes: Record<string, string | number>) => {
      for (const name in attributes) element.setAttribute(name, String(attributes[name]));
    };
    const node = <K extends keyof SVGElementTagNameMap>(tag: K, parent: Element) => {
      const element = document.createElementNS(SVG, tag);
      parent.appendChild(element);
      return element;
    };

    // Five clips: one per copy kind, plus the entrance alone for bands and comparisons.
    const defs = node("defs", surface);
    const clipNames = ["solidLit", "solidQuiet", "dashedLit", "dashedQuiet", "reveal"] as const;
    const clips = Object.fromEntries(
      clipNames.map((name) => {
        const clip = node("clipPath", defs);
        clip.id = `${id}-${name}`;
        return [name, node("rect", clip)];
      }),
    ) as Record<(typeof clipNames)[number], SVGRectElement>;
    const bandLayer = node("g", surface);
    bandLayer.setAttribute("clip-path", `url(#${id}-reveal)`);
    const lineLayer = node("g", surface);

    const points = new Map<string, PointState>();
    const bandPoints = new Map<string, BandState>();
    const tones = new Map<string, number>();
    const bands = new Map<string, SVGPathElement>();
    const known = new Set<string>();

    const clipUrls = {
      solidLit: `url(#${id}-solidLit)`,
      solidQuiet: `url(#${id}-solidQuiet)`,
      dashedLit: `url(#${id}-dashedLit)`,
      dashedQuiet: `url(#${id}-dashedQuiet)`,
      reveal: `url(#${id}-reveal)`,
    };
    const paint: SeriesMaterial = createSeriesMaterial(root, lineLayer, clipUrls, shared.material);

    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      width = r.width;
      height = r.height;
      surface.setAttribute("viewBox", `0 0 ${width} ${height}`);
      paint.resize({ width, height, left: r.left, top: r.top });
      // Redrawn at once: the resize cleared the light canvas, and a frame later would show it
      // blank.
      redraw();
    });
    observer.observe(root);
    // Drawn only near the screen, looping only on it; the lines draw in once the chart is a third
    // in view, on a clock held while it is away.
    const presence = chartPresence(root, () => wake(), { redraw });

    let replayed = shared.replay,
      began = presence.clock(performance.now()),
      raf = 0,
      last = 0;

    function spring(s: Spring, target: number, dt: number, snap: boolean) {
      if (snap) {
        s.value = target;
        s.velocity = 0;
        return false;
      }
      let moving = false;
      for (let k = 0, n = substeps(dt); k < n; k++) moving = springStep(s, target, dt / n);
      return moving;
    }

    function step(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
      if (!presence.active) {
        last = 0;
        return;
      }
      const now = presence.clock(frameTime);
      // The real time since the last frame; past a quarter second (or in a settled frame, for
      // print and export) the motion lands at its end instead of playing in slow motion.
      const { dt, snap: long } = frameDelta(now, last);
      const jump = long || presence.settling;
      last = now;
      if (shared.replay !== replayed) {
        replayed = shared.replay;
        began = now;
      }
      const resized = width !== drawnWidth || height !== drawnHeight;
      drawnWidth = width;
      drawnHeight = height;
      const target = shared.scene(width, height);
      const { plot } = target;
      const following = !!target.snap;
      // A zoomed view's lines run past the plot; the layer is cut at its edges.
      const clipPath = target.clip
        ? `inset(${target.clip.top}px ${Math.max(0, width - target.clip.right)}px ${Math.max(0, height - target.clip.bottom)}px ${Math.max(0, target.clip.left)}px)`
        : "";
      if (root!.style.clipPath !== clipPath) root!.style.clipPath = clipPath;
      const entrance = reduced ? 1 : drawProgress((now - began) / 1000);
      let moving = entrance < 1;
      // The entrance sweeps from just left of the plot to the frame's right edge.
      const start = plot.left - 8;
      const reveal = start + (width - start) * entrance;
      const clipsNow = lineClips({
        left: plot.left,
        right: plot.right,
        reveal,
        focus: target.focusX ?? null,
        forecast: target.forecastX ?? null,
        pad: 8,
      });
      const place = (rect: SVGRectElement, [a, b]: Interval) =>
        set(rect, { x: a, width: Math.max(0, b - a), y: -height, height: height * 3 });
      place(clips.solidLit, clipsNow.solidLit);
      place(clips.solidQuiet, clipsNow.solidQuiet);
      place(clips.dashedLit, clipsNow.dashedLit);
      place(clips.dashedQuiet, clipsNow.dashedQuiet);
      place(clips.reveal, [start, Math.min(plot.right + 8, reveal)]);

      const dark = shared.theme === "dark";
      const seen = new Set<string>();
      const seenLines = new Set<string>();
      const frames: LineFrameLine[] = target.lines.map((line) => {
        const fresh = !known.has(line.key);
        known.add(line.key);
        seenLines.add(line.key);
        let previous: PointState | undefined;
        const current: LinePoint[] = line.points.map((p) => {
          const key = `${line.key}|${p.id}`;
          if (p.y === null || !Number.isFinite(p.y)) {
            points.delete(key);
            previous = undefined;
            return { id: p.id, x: p.x, y: null };
          }
          let s = points.get(key);
          if (!s) {
            // A new point grows out of its left neighbour, so an appended reading slides in.
            const from = !fresh && previous ? previous : null;
            s = {
              x: { value: from ? from.x.value : p.x, velocity: 0 },
              y: { value: from ? from.y.value : p.y, velocity: 0 },
            };
            points.set(key, s);
          }
          const snap = reduced || resized || fresh || following || jump || !!line.snap;
          if (spring(s.x, p.x, dt, snap)) moving = true;
          if (spring(s.y, p.y, dt, snap)) moving = true;
          seen.add(key);
          previous = s;
          return { id: p.id, x: s.x.value, y: s.y.value };
        });

        let tone = tones.get(line.key) ?? line.lit;
        if (reduced || fresh || jump) tone = line.lit;
        else {
          tone += (line.lit - tone) * (1 - Math.exp(-12 * dt));
          if (Math.abs(line.lit - tone) > 0.004) moving = true;
          else tone = line.lit;
        }
        tones.set(line.key, tone);

        // A lone reading has no neighbour to join: it shows as a short stroke of the line.
        paint.draw(line.key, linePath(current, target.curve) + loneMarks(current), {
          role: line.compare ? "compare" : line.guess ? "guess" : "series",
          tint: line.colour,
          tone,
          width: line.width,
          focused: !!line.focused,
          forecastFrom: line.compare || line.guess ? null : (target.forecastX ?? null),
          tip: line.tip ?? null,
          wake: !!line.wake,
          clips: line.clips,
        });
        return { key: line.key, tone, points: current };
      });

      // Every series is painted together, so crossing light adds up.
      const focused = target.focus
        ? frames.find((line) => line.key === target.focus!.key)?.points[target.focus.index]
        : undefined;
      const focusLine = target.focus && target.lines.find((line) => line.key === target.focus!.key);
      paint.paint({
        theme: shared.theme,
        left: start,
        entrance,
        scrub: target.focusX ?? null,
        focus:
          focused && focused.y !== null && focusLine
            ? { x: focused.x, y: focused.y, tint: focusLine.colour }
            : null,
      });

      // Bands: a translucent fill between two edges, drawn under the lines.
      const seenBands = new Set<string>();
      for (const band of target.bands ?? []) {
        seenBands.add(band.key);
        const fresh = !known.has(`band|${band.key}`);
        known.add(`band|${band.key}`);
        let before: BandState | undefined;
        const current = band.points.map((p) => {
          const key = `band|${band.key}|${p.id}`;
          if (p.lower === null || p.upper === null) {
            bandPoints.delete(key);
            before = undefined;
            return { x: p.x, lower: null, upper: null };
          }
          let s = bandPoints.get(key);
          if (!s) {
            // Like a line's, a new point grows out of its left neighbour (a band revealed
            // point by point keeps pace with its line).
            const from = !fresh && before ? before : null;
            s = {
              x: { value: from ? from.x.value : p.x, velocity: 0 },
              lower: { value: from ? from.lower.value : p.lower, velocity: 0 },
              upper: { value: from ? from.upper.value : p.upper, velocity: 0 },
            };
            bandPoints.set(key, s);
          }
          before = s;
          const snap = reduced || resized || fresh || following || jump;
          if (spring(s.x, p.x, dt, snap)) moving = true;
          if (spring(s.lower, p.lower, dt, snap)) moving = true;
          if (spring(s.upper, p.upper, dt, snap)) moving = true;
          seen.add(key);
          return { x: s.x.value, lower: s.lower.value, upper: s.upper.value };
        });
        let path = bands.get(band.key);
        if (!path) {
          path = node("path", bandLayer);
          bands.set(band.key, path);
        }
        const toneKey = `band|${band.key}`;
        let tone = tones.get(toneKey) ?? band.lit;
        if (reduced || fresh || jump) tone = band.lit;
        else {
          tone += (band.lit - tone) * (1 - Math.exp(-12 * dt));
          if (Math.abs(band.lit - tone) > 0.004) moving = true;
          else tone = band.lit;
        }
        tones.set(toneKey, tone);
        set(path, {
          d: bandPath(current, target.curve),
          fill: seriesInk(band.colour, tone, shared.theme),
          opacity: dark ? 0.2 : 0.17,
        });
      }

      for (const [key] of points) if (!seen.has(key)) points.delete(key);
      for (const [key] of bandPoints) if (!seen.has(key)) bandPoints.delete(key);
      for (const key of [...known])
        if (!key.startsWith("band|") && !seenLines.has(key)) {
          known.delete(key);
          tones.delete(key);
        }
      for (const [key, path] of bands)
        if (!seenBands.has(key)) {
          path.remove();
          bands.delete(key);
          known.delete(`band|${key}`);
        }

      shared.onFrame?.(
        { plot, reveal, entrance, lines: frames, material: paint.kind },
        width,
        height,
      );
      if (moving && presence.running) raf = requestAnimationFrame(step);
      else last = 0;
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
      paint.destroy();
      defs.remove();
      bandLayer.remove();
      lineLayer.remove();
      shared.wake = () => {};
    };
  }, []);

  return { box, svg };
}
