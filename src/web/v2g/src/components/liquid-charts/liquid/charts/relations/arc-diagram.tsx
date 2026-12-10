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

import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import {
  arrived,
  ChartFrame,
  ChartScope,
  ChartState,
  ChartTooltip,
  cssToRgb,
  drawLightLines,
  easeOut,
  ENTER,
  Figure,
  lineBox,
  mutedText,
  resolveStyle,
  stagger,
  TooltipFoot,
  TYPE,
  useActive,
  useValueLabels,
  ValueLabel,
  type ChartConfig,
  type Density,
  type DotFrame,
  type DotMark,
  type LabelMode,
  type LightLine,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  arcAt,
  arcLayout,
  arcPath,
  arcPoint,
  arcStep,
  nodeAt,
  type ArcLink,
  type ArcLinkDatum,
  type ArcNode,
  type ArcNodeDatum,
} from "./arc-layout";
import {
  colourFor,
  moveTip,
  nameFor,
  plainShare,
  plainValue,
  RELATIONS_SKELETON,
  useWidth,
  type RelationsFormat,
} from "./parts";
import { chartPresence, frameDelta, substeps } from "@/components/liquid-charts/liquid/core/presence";
import { useEffect, useMemo, useRef, type ReactNode } from "react";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./relations.css";
import { BeadLayer } from "./layers";

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-relations-");

export type ArcDiagramProps = {
  nodes: readonly ArcNodeDatum[];
  links: readonly ArcLinkDatum[];
  /** Colours and names by group (or by node key for nodes without a group). */
  config: ChartConfig;
  /** Group order along the line (default: config order, then first appearance). */
  groups?: readonly string[];
  /** Nodes grouped (the default) or exactly as given. */
  order?: "group" | "given";
  /** What sizes a bead: its number of links (the default) or its `value`. */
  size?: "degree" | "value";
  /** Arcs over the line, or `split`: links whose source sits left of their target over it and the
   * rest under it, so the side reads as a direction. A link's own `side` wins. */
  arcs?: "above" | "split";
  /** Which end colours an arc: its source (the default) or its target. */
  colourBy?: "source" | "target";
  /** What a link's weight counts, for the tooltip ("Papers", "Imports"). */
  valueLabel?: string;
  /** Links have a direction (source to target): read as "a → b" (default: when any arc is under
   * the line). */
  directed?: boolean;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** The node or arc in focus: nodes first, along the line, then arcs. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** Names under the line: `auto`/`all` as many as fit (the best connected first), `ends` the
   * first and last, `none` only the one in focus. Never rotated. */
  labels?: LabelMode;
  tooltip?: boolean;
  format?: RelationsFormat;
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  /** One sentence for the node or arc in focus, read aloud. */
  describe?: (item: { node?: ArcNode; link?: ArcLink }) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.49, 1];
type Item = { node: ArcNode; link?: undefined } | { link: ArcLink; node?: undefined };
/** "web’s", "utils’". */
const possessive = (name: string) => (/s$/i.test(name) ? `${name}’` : `${name}’s`);

/* ——— Arcs of light: drawn in from their source, sprung between data ——— */

type LightArc = {
  key: string;
  cx: number;
  rx: number;
  ry: number;
  side: "above" | "below";
  /** The y the arc stands on. */
  base: number;
  fromLeft: boolean;
  width: number;
  colour: Rgb;
  presence: number;
  delay: number;
};

/** One light-line canvas for arcs: each draws in from its source on entrance (and when it first
 * appears), springs to new spans and heights, and fades its presence in and out of focus. */
function useLightArcs({
  theme,
  layout,
  replay,
  bleed = 18,
}: {
  theme: Theme;
  layout: (width: number, height: number) => LightArc[];
  replay: number;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const live = useRef({ theme, layout, replay, wake: () => {} });
  useEffect(() => {
    Object.assign(live.current, { theme, layout, replay });
    live.current.wake();
  });
  useEffect(() => {
    const surface = canvas.current,
      root = box.current;
    const ctx = surface?.getContext("2d");
    if (!surface || !root || !ctx) return;
    const shared = live.current;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0,
      height = 0,
      ratio = 1,
      sized = "";
    const offset = { x: bleed, y: bleed };
    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      ratio = pixelRatio(2);
      const device = pixelRatio();
      const fraction = (value: number) => ((((value * device) % 1) + 1) % 1) / device;
      width = r.width;
      height = r.height;
      offset.x = bleed + fraction(r.left);
      offset.y = bleed + fraction(r.top);
      const cw = Math.ceil(width + offset.x + bleed),
        ch = Math.ceil(height + offset.y + bleed);
      surface.width = cw * ratio;
      surface.height = ch * ratio;
      Object.assign(surface.style, {
        position: "absolute",
        left: `${-offset.x}px`,
        top: `${-offset.y}px`,
        width: `${cw}px`,
        height: `${ch}px`,
      });
      // Redrawn at once: the resize cleared the canvas, and a frame later would show it blank.
      redraw();
    });
    observer.observe(root);
    type Spring = { value: number; velocity: number };
    const state = new Map<string, { geometry: Spring[]; presence: number; born: number }>();
    const spring = (s: Spring, target: number, dt: number) => {
      for (let k = 0, n = substeps(dt); k < n; k++) {
        s.velocity += (110 * (target - s.value) - 21 * s.velocity) * (dt / n);
        s.value += s.velocity * (dt / n);
      }
      if (Math.abs(target - s.value) < 0.2 && Math.abs(s.velocity) < 1) {
        s.value = target;
        s.velocity = 0;
        return false;
      }
      return true;
    };
    // Drawn only near the screen, looping only on it; the arcs draw in once the chart is a third in
    // view, on a clock held while it is away.
    const presence = chartPresence(root, () => wake(), { redraw });
    let replayed = shared.replay,
      start = presence.clock(performance.now()),
      raf = 0,
      last = 0;
    function frame(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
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
        state.clear();
      }
      const elapsed = (now - start) / 1000;
      const size = `${width}x${height}`;
      const resized = size !== sized;
      sized = size;
      let moving = false;
      const seen = new Set<string>();
      const lines: LightLine[] = shared.layout(width, height).map((arc) => {
        seen.add(arc.key);
        const target = [arc.cx, arc.rx, arc.ry, arc.base, arc.width];
        let s = state.get(arc.key);
        if (!s) {
          s = {
            geometry: target.map((value) => ({ value, velocity: 0 })),
            presence: arc.presence,
            born: !presence.settling && elapsed > 1.5 ? elapsed : 0,
          };
          state.set(arc.key, s);
        }
        if (reduced || resized || jump)
          s.geometry.forEach((g, i) => {
            g.value = target[i];
            g.velocity = 0;
          });
        else
          s.geometry.forEach((g, i) => {
            if (spring(g, target[i], dt)) moving = true;
          });
        if (reduced || jump) s.presence = arc.presence;
        else {
          s.presence += (arc.presence - s.presence) * (1 - Math.exp(-11 * dt));
          if (Math.abs(arc.presence - s.presence) > 0.004) moving = true;
          else s.presence = arc.presence;
        }
        const share = reduced
          ? 1
          : s.born
            ? easeOut((elapsed - s.born) / 0.6)
            : easeOut((elapsed - ENTER.delay - arc.delay) / ENTER.mark);
        if (share < 1) moving = true;
        const [cx, rx, ry, base, w] = s.geometry.map((g) => g.value);
        return {
          key: arc.key,
          // In canvas px, so the bloom has the whole bleed to fade into.
          path:
            share > 0
              ? arcPath(
                  { cx: cx + offset.x, rx, ry, side: arc.side },
                  arc.fromLeft,
                  base + offset.y,
                  share,
                )
              : "",
          colour: arc.colour,
          width: w,
          presence: s.presence,
        };
      });
      for (const key of state.keys()) if (!seen.has(key)) state.delete(key);
      ctx!.setTransform(ratio, 0, 0, ratio, 0, 0);
      drawLightLines(ctx!, {
        theme: shared.theme,
        lines: lines.filter((line) => line.path),
        width: Math.ceil(width + offset.x + bleed),
        height: Math.ceil(height + offset.y + bleed),
      });
      if (moving && presence.running) raf = requestAnimationFrame(frame);
      else last = 0;
    }
    function wake() {
      if (!raf) raf = requestAnimationFrame(frame);
    }
    /** Draws a frame now: after a resize, and for print and export. */
    function redraw() {
      cancelAnimationFrame(raf);
      raf = 0;
      frame(performance.now());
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

/**
 * An arc diagram: nodes as glass beads on a line, sized by how connected they are, and links as
 * quiet arcs of light whose width shows their weight, over the line (or, split, under it too).
 * Hover a node to light its arcs and its neighbours; the rest goes graphite. Names sit under the
 * line, never rotated: when they don't all fit, the best connected keep theirs. Arrow keys: Left
 * and Right along the line, Up and Down through a node's arcs. Arcs draw in from their sources;
 * new data springs every bead and arc. Without WebGL the beads draw flat.
 */
export function ArcDiagram({
  nodes: nodeData,
  links: linkData,
  config,
  groups,
  order = "group",
  size = "degree",
  arcs = "above",
  colourBy = "source",
  valueLabel = "Weight",
  directed: directedProp,
  theme: themeProp,
  height,
  density = "standard",
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  format = { kind: "number" },
  material,
  loading = false,
  empty = false,
  error = false,
  replay = 0,
  label,
  describe,
  className,
}: ArcDiagramProps) {
  const theme = usePageTheme(themeProp);
  const tile = density === "tile";
  const plotHeight = height ?? (tile ? 180 : density === "hero" ? 420 : 320);
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const narrow = width > 0 && width < 520;
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);
  const home = useRef<number | null>(null);

  const groupOrder = useMemo(() => groups ?? Object.keys(config), [groups, config]);
  const colours = useMemo(() => {
    const map = new Map<string, { css: string; rgb: Rgb }>();
    const keys = [...new Set([...groupOrder, ...nodeData.map((n) => n.group ?? n.key)])];
    keys.forEach((key, i) => {
      const css = colourFor(config, key, i, theme);
      map.set(key, { css, rgb: cssToRgb(css) ?? FALLBACK });
    });
    return map;
  }, [groupOrder, nodeData, config, theme]);
  const colourOf = (group: string) =>
    colours.get(group) ?? { css: "var(--chart-ink-3)", rgb: FALLBACK };
  const nameOf = (node: ArcNode) => nameFor(config, node.key, node.name);
  const groupName = (group: string) => nameFor(config, group);

  /* ——— Geometry: the line, the names under it, arcs over (and under) it ——— */
  const showNames = labels !== "none" && !tile;
  const anyBelow = arcs === "split" || linkData.some((l) => l.side === "below");
  // The name row holds a name 5px under the largest bead: its line box is the frame's (13px at
  // the frame's line height), so every name fits even when no arc runs below the line.
  const labelRow = showNames ? Math.ceil(5 + lineBox(TYPE.label)) + 3 : 6;
  const rMax = tile || narrow ? 7 : 10;
  const layoutAt = (w: number, h: number) => {
    const top = 8;
    const baseline = anyBelow ? Math.round((h - labelRow) * 0.6) : h - labelRow - rMax - 2;
    const below = anyBelow ? baseline + rMax + labelRow : baseline;
    return arcLayout(nodeData, linkData, {
      width: w - 4,
      baseline,
      below,
      up: baseline - rMax - top,
      down: anyBelow ? h - below - 6 : 0,
      order,
      groups: groupOrder,
      size,
      arcs,
      radius: [narrow || tile ? 2.5 : 3, rMax],
      stroke: narrow || tile ? [1, 4] : [1.1, 6],
    });
  };
  const laidRaw = layoutAt(width || 600, plotHeight);
  const laid = {
    ...laidRaw,
    nodes: laidRaw.nodes.map((node) => ({ ...node, x: node.x + 2 })),
    links: laidRaw.links.map((link) => ({ ...link, cx: link.cx + 2 })),
  };
  const shifted = (w: number, h: number) => {
    const raw = layoutAt(w, h);
    return {
      ...raw,
      nodes: raw.nodes.map((node) => ({ ...node, x: node.x + 2 })),
      links: raw.links.map((link) => ({ ...link, cx: link.cx + 2 })),
    };
  };
  const n = laid.nodes.length;
  const items: Item[] = [
    ...laid.nodes.map((node) => ({ node })),
    ...laid.links.map((link) => ({ link })),
  ];
  const nothing = empty || (!loading && !error && !laid.nodes.length && width > 0);
  const status = loading ? "loading" : error ? "error" : nothing ? "empty" : null;

  const style = resolveStyle({
    geometry: "layout",
    marks: ["node", "stroke"],
    markCount: laid.nodes.length,
    smallestMark: laid.nodes.length ? Math.min(...laid.nodes.map((node) => node.r * 2)) : undefined,
    density,
    material,
  });
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    for (const warning of style.warnings) console.warn(`[ArcDiagram] ${warning.message}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [style.warnings.map((w) => w.rule).join()]);

  /* ——— Focus: a node lights its arcs and neighbours; an arc lights itself and its ends ——— */
  const focus = active !== null && !status ? (items[active] ?? null) : null;
  const linkLit = (l: ArcLink) => {
    if (!focus) return true;
    if (focus.link) return l.index === focus.link.index;
    return l.source === focus.node.index || l.target === focus.node.index;
  };
  const litNodes = new Set<number>();
  if (focus?.node) litNodes.add(focus.node.index);
  for (const l of laid.links)
    if (focus && linkLit(l)) {
      litNodes.add(l.source);
      litNodes.add(l.target);
    }
  const nodeLit = (i: number) => !focus || litNodes.has(i);
  const median = (() => {
    const values = laid.links.map((l) => l.value).sort((a, b) => a - b);
    return values.length ? values[Math.floor(values.length / 2)] : 0;
  })();

  function arcLights(w: number, h: number): LightArc[] {
    if (status) return [];
    const now = shifted(w, h);
    return [...now.links]
      .sort((a, b) => Number(linkLit(a)) - Number(linkLit(b)) || b.value - a.value)
      .map((l) => {
        const lit = linkLit(l);
        const s = now.nodes[l.source],
          t = now.nodes[l.target];
        const end = colourBy === "target" ? t : s;
        // Quiet at rest; on a narrow card the lighter half quieter still, so the structure reads.
        const rest = narrow && l.value < median ? 0.38 : 0.6;
        return {
          key: l.key,
          cx: l.cx,
          rx: l.rx,
          ry: l.ry,
          side: l.side,
          base: l.side === "above" ? now.baseline : now.below,
          fromLeft: s.x <= t.x,
          width: l.width,
          colour: colourOf(end.group).rgb,
          presence: !focus ? rest : lit ? (focus.link ? 1.2 : 1.05) : 0.14,
          delay: 0.25 + 0.5 * (Math.min(s.x, t.x) / Math.max(1, w)),
        };
      });
  }
  const { box: lightsBox, canvas: lightsCanvas } = useLightArcs({
    theme,
    layout: arcLights,
    replay,
  });

  function beadMarks(w: number, h: number): DotMark[] {
    if (status) return [];
    const now = shifted(w, h);
    const delay = stagger(now.nodes.length);
    return now.nodes.map((node, i) => ({
      key: node.key,
      x: node.x,
      y: now.baseline,
      r: node.r,
      tint: colourOf(node.group).rgb,
      lit: nodeLit(node.index) ? 1 : 0,
      delay: i * delay,
    }));
  }

  /* ——— Names under the line, and the tooltip ——— */
  function onFrame(frames: DotFrame[], w: number, h: number) {
    const now = shifted(w, h);
    const byKey = new Map(frames.map((f) => [f.key, f]));
    // One row of names, under the largest bead, so they read as a line.
    const row = now.baseline + Math.max(0, ...now.nodes.map((node) => node.r));
    valueLabels.place(
      now.nodes.map((node, i) => {
        const f = byKey.get(node.key);
        const isActive = focus?.node?.index === node.index;
        const shown =
          labels === "none" || tile
            ? false
            : labels === "ends"
              ? i === 0 || i === now.nodes.length - 1
              : true;
        return {
          id: node.key,
          x: f?.cx ?? node.x,
          y: row,
          side: "below" as const,
          offset: 5,
          flip: false,
          priority: isActive
            ? Infinity
            : shown && arrived(f ?? { fill: 1 })
              ? (focus && litNodes.has(node.index) ? 1e12 : 1) + node.value * 1000 + node.weight
              : 0,
          lifted: isActive,
        };
      }),
      // Names in one row need clear air between them, or two read as one ("iconscomponents").
      { bounds: { left: 0, top: 0, right: w, bottom: h }, gap: 6 },
    );
    if (tip.current && focus) {
      const tw = tip.current.offsetWidth,
        th = tip.current.offsetHeight;
      let left: number, top: number;
      if (focus.node) {
        // Where it covers least of the node's own arcs, its bead and the names: beside the bead
        // above the line, over it, or high in the plot.
        const node = now.nodes[focus.node.index];
        const samples: { x: number; y: number; weight: number }[] = [];
        for (const l of now.links) {
          if (!linkLit(l)) continue;
          const base = l.side === "above" ? now.baseline : now.below;
          const fromLeft = now.nodes[l.source].x <= now.nodes[l.target].x;
          for (let i = 0; i <= 24; i++)
            samples.push({ ...arcPoint(l, fromLeft, base, i / 24), weight: l.width });
        }
        const above = now.baseline - node.r - 12 - th;
        const xs = [node.x + node.r + 12, node.x - node.r - 12 - tw, node.x - tw / 2];
        const ys = [above, 4, (4 + above) / 2];
        let best = { left: xs[0], top: ys[0] },
          score = Infinity;
        ys.forEach((y, j) =>
          xs.forEach((x0, i) => {
            const x = Math.max(4, Math.min(w - tw - 4, x0));
            const t = Math.max(4, Math.min(h - th - 4, y));
            const covered = samples.reduce(
              (sum, p) =>
                p.x > x - 4 && p.x < x + tw + 4 && p.y > t - 4 && p.y < t + th + 4
                  ? sum + p.weight
                  : sum,
              0,
            );
            const value = covered * 10 + (i + j) * 2 + Math.abs(x + tw / 2 - node.x) / 40;
            if (value < score) {
              score = value;
              best = { left: x, top: t };
            }
          }),
        );
        left = best.left;
        top = best.top;
      } else {
        // Inside the arch, under its crown, when there is room; else over the crown.
        const l = now.links[focus.link!.index];
        const base = l.side === "above" ? now.baseline : now.below;
        const crown = l.side === "above" ? base - l.ry : base + l.ry;
        left = l.cx - tw / 2;
        const room = l.ry - l.width - 26;
        if (room > th)
          top = l.side === "above" ? crown + l.width / 2 + 12 : crown - l.width / 2 - 12 - th;
        else top = l.side === "above" ? crown - l.width / 2 - 12 - th : crown + l.width / 2 + 12;
      }
      moveTip(tip.current, {
        left: Math.round(Math.max(4, Math.min(w - tw - 4, left)) * 100) / 100,
        top: Math.round(Math.max(4, Math.min(h - th - 4, top)) * 100) / 100,
      });
    }
  }
  const lastFrame = useRef<{ frames: DotFrame[]; w: number; h: number } | null>(null);
  useEffect(() => {
    const f = lastFrame.current;
    if (f) onFrame(f.frames, f.w, f.h);
  });

  /** The node or arc under a point, as an item index. */
  function pick(x: number, y: number, w: number, h: number): number | null {
    const now = shifted(w, h);
    const node = nodeAt(now, x, y, labelRow);
    if (node !== null) return node;
    const link = arcAt(now, x, y, 4);
    return link === null ? null : n + link;
  }

  /* ——— Words ——— */
  const value = (v: number) => plainValue(v, format);
  const directed = directedProp ?? anyBelow;
  const speak = (item: Item) => {
    if (describe) return describe(item);
    if (item.node) {
      const node = item.node;
      return `${nameOf(node)} (${groupName(node.group)}): ${node.degree} links, ${value(node.weight)} ${valueLabel.toLowerCase()}.`;
    }
    const l = item.link;
    const s = laid.nodes[l.source],
      t = laid.nodes[l.target];
    return `${nameOf(s)} ${directed ? "to" : "and"} ${nameOf(t)}: ${value(l.value)} ${valueLabel.toLowerCase()}, ${plainShare(s.weight ? l.value / s.weight : 0)} of ${possessive(nameOf(s))} ${valueLabel.toLowerCase()}.`;
  };

  let rows: TooltipRow[] = [];
  let title: ReactNode = null;
  let foot: ReactNode = null;
  if (focus?.node) {
    const node = focus.node;
    const c = colourOf(node.group).css;
    title = (
      <>
        <span className={styles.tipStrong}>{nameOf(node)}</span>
        {node.group !== node.key ? ` · ${groupName(node.group)}` : ""}
      </>
    );
    rows = [
      {
        label: valueLabel,
        color: c,
        value: <Figure value={node.weight} {...format} className={roles.figureS} />,
      },
      {
        label: "Links",
        color: c,
        muted: true,
        value: (
          <Figure value={node.degree} kind="number" className={`${roles.figureS} ${mutedText}`} />
        ),
      },
    ];
  } else if (focus?.link) {
    const l = focus.link;
    const s = laid.nodes[l.source],
      t = laid.nodes[l.target];
    title = (
      <>
        {nameOf(s)} {directed ? "→" : "·"} <span className={styles.tipStrong}>{nameOf(t)}</span>
      </>
    );
    rows = [
      {
        label: valueLabel,
        color: colourOf((colourBy === "target" ? t : s).group).css,
        value: <Figure value={l.value} {...format} className={roles.figureS} />,
      },
    ];
    foot = (
      <TooltipFoot>
        <Figure value={s.weight ? l.value / s.weight : 0} kind="percent" decimals={1} /> of{" "}
        {possessive(nameOf(s))} {valueLabel.toLowerCase()}
      </TooltipFoot>
    );
  }

  return (
    <ChartScope theme={theme} className={className}>
      <div ref={wrap} className={styles.chart}>
        <ChartFrame
          credit={<LiquidCredit />}
          theme={theme}
          height={plotHeight}
          insets={{ left: 0, right: 0, top: 0, bottom: 0 }}
          count={status ? 0 : items.length}
          active={status ? null : active}
          onActiveChange={(index) => {
            if (index !== null && index < n) home.current = index;
            setActive(index);
          }}
          plotRef={lightsBox}
          pick={(x, y, size) => (status ? null : pick(x, y, size.width, size.height))}
          keys={(key, current) => {
            if (status || !n) return undefined;
            if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(key))
              return undefined;
            const next = arcStep(laid, current, key, home.current);
            if (next !== null && next < n) home.current = next;
            return next;
          }}
          label={`${label}. Left and Right move along the line, Up and Down through a node’s arcs.`}
          describe={(index) => (items[index] ? speak(items[index]) : "")}
          table={{
            caption: label,
            columns: ["From", "To", valueLabel],
            rows: laid.links.map((l) => [
              nameOf(laid.nodes[l.source]),
              nameOf(laid.nodes[l.target]),
              value(l.value),
            ]),
          }}
        >
          {!status && laid.nodes.length > 1 && (
            <svg className={styles.layer} aria-hidden="true">
              <line
                className={styles.baseline}
                x1={laid.nodes[0].x}
                x2={laid.nodes[laid.nodes.length - 1].x}
                y1={laid.baseline + 0.5}
                y2={laid.baseline + 0.5}
              />
            </svg>
          )}
          <canvas ref={lightsCanvas} aria-hidden="true" />
          <BeadLayer
            theme={theme}
            replay={replay}
            flat={style.materials.node === "flat"}
            layout={beadMarks}
            onFrame={(frames, w, h) => {
              lastFrame.current = { frames, w, h };
              onFrame(frames, w, h);
            }}
          />
          {status === "loading" && <ChartState kind="loading" skeleton={RELATIONS_SKELETON.arc} />}
          {status && status !== "loading" && (
            <ChartState
              kind={status}
              message={
                status === "error"
                  ? typeof error === "boolean"
                    ? undefined
                    : error
                  : typeof empty === "boolean"
                    ? undefined
                    : empty
              }
            />
          )}
          {!status &&
            laid.nodes.map((node) => (
              <ValueLabel
                key={node.key}
                ref={valueLabels.ref(node.key)}
                active={focus?.node?.index === node.index}
              >
                <span
                  className={`${styles.text} ${roles.lift}`}
                  style={{
                    opacity: focus && !nodeLit(node.index) ? 0.38 : undefined,
                    transformOrigin: "50% 0",
                  }}
                >
                  <span className={`${styles.name} ${roles.caption}`}>{nameOf(node)}</span>
                </span>
              </ValueLabel>
            ))}
          {!status && tooltip && focus && (
            <ChartTooltip ref={tip} title={title} rows={rows} footer={foot ?? undefined} />
          )}
        </ChartFrame>
      </div>
    </ChartScope>
  );
}
