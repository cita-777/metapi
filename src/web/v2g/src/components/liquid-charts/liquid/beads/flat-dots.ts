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
 * The flat path for round marks, the bead layer's twin. Beads that read better flat (under 5px
 * across, more than about 160, or forced flat) and browsers without WebGL take the same `DotMark`
 * layout, springs, tone easing, staggered entrance and `onFrame`, so labels, the focus marker and
 * the tooltip follow flat dots exactly as they follow beads. One 2D canvas, so thousands of dots
 * stay cheap; translucent dots build up into density where they crowd. (From the points family.)
 */

import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import { chartPresence, frameDelta, substeps } from "@/components/liquid-charts/liquid/core/presence";
import { GRAPHITE, mixRgb, type Theme } from "@/components/liquid-charts/liquid/core/colour";
import type { DotFrame, DotMark } from "@/components/liquid-charts/liquid/core/mark-types";
import { cssRgb as css } from "@/components/liquid-charts/liquid/core/colour-scale";
import { easeOut } from "@/components/liquid-charts/liquid/core/geometry";
import { ENTER } from "@/components/liquid-charts/liquid/core/format";
import { useEffect, useRef } from "react";

type Spring = { value: number; velocity: number };
const spring = (s: Spring, target: number, dt: number, rest = 0.2) => {
  for (let k = 0, n = substeps(dt); k < n; k++) {
    s.velocity += (110 * (target - s.value) - 21 * s.velocity) * (dt / n);
    s.value += s.velocity * (dt / n);
  }
  if (Math.abs(target - s.value) < rest && Math.abs(s.velocity) < 1) {
    s.value = target;
    s.velocity = 0;
    return false;
  }
  return true;
};

/** Flat dots on one canvas: the bead layer's twin. */
export function useFlatDots({
  theme,
  layout,
  onFrame,
  replay = 0,
  alpha = 0.9,
  rim = true,
  bleed = 8,
}: {
  theme: Theme;
  layout: (width: number, height: number) => DotMark[];
  onFrame?: (dots: DotFrame[], width: number, height: number) => void;
  replay?: number;
  /** Each dot's opacity; below 1, overlaps build up into density. */
  alpha?: number;
  /** A fine rim in a deeper shade, so a lone flat dot keeps an edge. Off for dense clouds. */
  rim?: boolean;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const live = useRef({ theme, layout, onFrame, replay, alpha, rim, wake: () => {} });

  useEffect(() => {
    Object.assign(live.current, { theme, layout, onFrame, replay, alpha, rim });
    live.current.wake();
  });

  useEffect(() => {
    const surface = canvas.current,
      root = box.current;
    const ctx = surface?.getContext("2d");
    if (!surface || !root || !ctx) return;
    const shared = live.current;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const edge = bleed;
    let width = 0,
      height = 0,
      ratio = 1;
    const offset = { x: edge, y: edge };
    // A whole number of CSS px on a whole device pixel, or the browser resamples the canvas.
    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      ratio = pixelRatio(2);
      const fraction = (value: number) => ((((value * ratio) % 1) + 1) % 1) / ratio;
      width = r.width;
      height = r.height;
      offset.x = edge + fraction(r.left);
      offset.y = edge + fraction(r.top);
      const w = Math.ceil(width + offset.x + edge),
        h = Math.ceil(height + offset.y + edge);
      surface.width = Math.max(1, Math.round(w * ratio));
      surface.height = Math.max(1, Math.round(h * ratio));
      Object.assign(surface.style, {
        left: `${-offset.x}px`,
        top: `${-offset.y}px`,
        width: `${w}px`,
        height: `${h}px`,
      });
      wake();
    });
    observer.observe(root);
    const state = new Map<string, { x: Spring; y: Spring; r: Spring; tone: number }>();
    const presence = chartPresence(root, () => wake(), { redraw });
    let replayed = shared.replay,
      start = presence.clock(performance.now()),
      raf = 0,
      last = 0;

    function step(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
      // Offscreen or in a hidden tab: keep everything as it is and draw nothing until it is back.
      // Time runs on the presence clock, held meanwhile.
      if (!presence.active) {
        last = 0;
        return;
      }
      const now = presence.clock(frameTime);
      // The real time since the last frame; past a quarter second (or in a settled frame, for
      // print and export) the motion lands at its end instead of playing in slow motion.
      const { dt, snap } = frameDelta(now, last);
      const jump = snap || presence.settling;
      last = now;
      if (shared.replay !== replayed) {
        replayed = shared.replay;
        start = now;
      }
      const elapsed = (now - start) / 1000;
      const graphite = GRAPHITE[shared.theme];
      let moving = false;
      const seen = new Set<string>();
      const frames: DotFrame[] = shared.layout(width, height).map((target) => {
        seen.add(target.key);
        let dot = state.get(target.key);
        if (!dot) {
          dot = {
            x: { value: target.x, velocity: 0 },
            y: { value: target.y, velocity: 0 },
            r: { value: target.r, velocity: 0 },
            tone: target.lit,
          };
          state.set(target.key, dot);
        }
        if (reduced || jump) {
          dot.x = { value: target.x, velocity: 0 };
          dot.y = { value: target.y, velocity: 0 };
          dot.r = { value: target.r, velocity: 0 };
          dot.tone = target.lit;
        } else {
          if (spring(dot.x, target.x, dt)) moving = true;
          if (spring(dot.y, target.y, dt)) moving = true;
          if (spring(dot.r, target.r, dt, 0.1)) moving = true;
          dot.tone += (target.lit - dot.tone) * (1 - Math.exp(-11 * dt));
          if (Math.abs(target.lit - dot.tone) > 0.004) moving = true;
          else dot.tone = target.lit;
        }
        const entrance = reduced
          ? 1
          : easeOut((elapsed - ENTER.delay - (target.delay ?? 0)) / ENTER.small);
        if (entrance < 1) moving = true;
        return {
          ...target,
          cx: dot.x.value,
          cy: dot.y.value,
          radius: Math.max(0.5, dot.r.value),
          tone: dot.tone,
          fill: entrance * (target.level ?? 1),
          shown: entrance,
        };
      });
      for (const key of state.keys()) if (!seen.has(key)) state.delete(key);

      ctx!.setTransform(ratio, 0, 0, ratio, 0, 0);
      ctx!.clearRect(0, 0, surface!.width / ratio, surface!.height / ratio);
      ctx!.translate(offset.x, offset.y);
      const dark = shared.theme === "dark";
      for (const dot of frames) {
        if (dot.fill <= 0.001) continue;
        const colour = mixRgb(graphite, dot.tint, dot.tone);
        // Entrance: each dot grows in from 60% and fades up.
        const r = dot.radius * (0.6 + 0.4 * dot.fill);
        ctx!.beginPath();
        ctx!.arc(dot.cx, dot.cy, r, 0, Math.PI * 2);
        ctx!.fillStyle = css(colour, shared.alpha * dot.fill);
        ctx!.fill();
        if (shared.rim && r > 2.5) {
          ctx!.lineWidth = 1;
          ctx!.strokeStyle = css(
            mixRgb(colour, dark ? [1, 1, 1] : [0.08, 0.08, 0.08], dark ? 0.25 : 0.22),
            0.55 * dot.fill,
          );
          ctx!.beginPath();
          ctx!.arc(dot.cx, dot.cy, r - 0.5, 0, Math.PI * 2);
          ctx!.stroke();
        }
      }
      shared.onFrame?.(frames, width, height);
      // It loops only on screen once entered (about a third visible); else it holds this frame.
      if (moving && presence.running) raf = requestAnimationFrame(step);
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
    wake();
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      presence.stop();
      shared.wake = () => {};
    };
    // The bleed is fixed for the canvas's life.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { box, canvas };
}
