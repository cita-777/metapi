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

import { useChartWords } from "@/components/liquid-charts/liquid/core/chart-words";
import {
  ChartFrame,
  ChartScope,
  ChartState,
  ChartTooltip,
  clamp01,
  cssToRgb,
  Delta,
  Figure,
  HeightNote,
  mutedText,
  placeTooltip,
  resolveStyle,
  TAU,
  textWidth,
  useActive,
  ViewSwitch,
  wrapAngle,
  type ChartConfig,
  type Density,
  type LabelMode,
  type Rgb,
  type Theme,
  type TooltipRow,
  type View,
} from "@/components/liquid-charts/liquid/core";
import {
  framePinned,
  layoutPinLabels,
  pinPoints,
  slabExtent,
  slabPin,
  useRingMarks,
  type PinRequest,
  type RingFrame,
  type RingLayout,
  type RingMark,
} from "@/components/liquid-charts/liquid/rings";
import {
  arcAt,
  measureHeights,
  sunburstLayout,
  sunburstRings,
  sunburstStep,
  sunburstTracks,
  type SunburstArc,
  type SunburstRing,
} from "./sunburst-layout";
import {
  Breadcrumb,
  Chevron,
  familyColour,
  nameOf,
  partsFoot,
  plainShare,
  plainValue,
  useWidth,
  type HierarchyFormat,
} from "./parts";
import {
  buildTree,
  familyTint,
  findNode,
  pathTo,
  shareOf,
  within,
  type HierarchyDatum,
  type TreeNode,
} from "./tree";
import { useCallback, useEffect, useId, useMemo, useRef, useState, type ReactNode } from "react";
import type { GlassCamera } from "@/components/liquid-charts/liquid/glass/liquid-glass";
import "@/components/liquid-charts/liquid/rings/pin-labels.css";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { createRingGlass } from "@/components/liquid-charts/liquid/glass";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { arcTextFits, arcTextPath } from "./arc-text";
import "./hierarchy.css";

/** The clock, for drills, effects and frames: never read while rendering. */
const clock = () => performance.now();

const pins = cssModule(undefined, "lc-pin-labels-");
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-hierarchy-");

export type SunburstProps = {
  data: HierarchyDatum | readonly HierarchyDatum[];
  /** Colours for the top-level parts, by key; their parts are tints of them. */
  config: ChartConfig;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** Rings in view below the centre: 2 (the default) or 3. Narrow cards drop a ring last. */
  levels?: 2 | 3;
  rootName?: string;
  sort?: "value" | "none";
  /** The part at the centre (drilled into), by id; null for the whole. Controlled when passed. */
  view?: string | null;
  onViewChange?: (id: string | null) => void;
  /** The arc in focus, by index: inner ring first, clockwise. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** `none` drops the names curved along the inner rings; the list still names every part. */
  labels?: LabelMode;
  tooltip?: boolean;
  breadcrumb?: boolean;
  /** The list beside the rings (below them on a narrow card) naming each part and its share. */
  list?: boolean;
  format?: HierarchyFormat;
  material?: "glass" | "flat";
  /** Flat or tilted. Tilt is offered when height means something (`heightMeaning`). */
  tilt?: View;
  onTiltChange?: (view: View) => void;
  /** Show the Flat / Tilt switch when the view can tilt (default true). Turn it off to place the
   * switch yourself, driving the view through `tilt` and `onTiltChange`. */
  viewSwitch?: boolean;
  /** What a tilted slab's height shows: each part's `measure`, or its depth (inner rings stand
   * taller, so levels read as tiers). */
  heightMeaning?: "second-measure" | "depth" | "none";
  measureLabel?: string;
  measureFormat?: HierarchyFormat;
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  describe?: (node: TreeNode) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.49, 1];
const SLOTS = [0, 1, 2] as const;
const RING_GAP = 2;
const NAME_SIZE = 11.5;
const ease = (t: number) => {
  const u = clamp01(t);
  return u * u * (3 - 2 * u);
};
const round = (v: number) => Math.round(v * 100) / 100;

type Transition = { at: number; from: TreeNode; to: TreeNode };
type Geometry = {
  cx: number;
  cy: number;
  outer: number;
  rings: SunburstRing[];
  tilt: { rings: SunburstRing[]; camera: GlassCamera; low: number; high: number };
};

/**
 * A sunburst in glass rings: the whole at the centre, its parts in the first ring, their parts in
 * the next, each arc its exact share. Inner arcs carry their names curved along them; a list beside
 * the rings names every part with its share, grouped under its parent, and hovering a row lights
 * its arc (and the other way round). Hover lights the path from the centre to an arc, the rest goes
 * graphite; click an arc to bring it to the centre (click the centre, or Escape, to go back). All
 * the rings are one raymarched glass canvas on the page's shared context, so a drill springs parts
 * to their new rings instead of replaying the entrance, and tilted slabs stand in true depth. Where height means something,
 * a Flat / Tilt switch stands the rings up, slabs as tall as a second measure (or tiered by depth),
 * and the outer ring's slabs (and the one in focus) carry pins: plain labels on vertical stems.
 */
export function Sunburst({
  data,
  config,
  theme: themeProp,
  height,
  density = "standard",
  levels: levelsProp = 2,
  rootName = "Total",
  sort = "value",
  view: viewProp,
  onViewChange,
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  breadcrumb,
  list = true,
  format = { kind: "number" },
  material = "glass",
  tilt: tiltProp,
  onTiltChange,
  viewSwitch = true,
  heightMeaning = "none",
  measureLabel,
  measureFormat = { kind: "percent", decimals: 1, signed: true },
  loading = false,
  empty = false,
  error = false,
  replay = 0,
  label,
  describe,
  className,
}: SunburstProps) {
  const words = useChartWords();
  const theme = usePageTheme(themeProp);
  const compact = density === "tile";
  const plotHeight = height ?? (compact ? 180 : density === "hero" ? 420 : 340);
  const tree = useMemo(() => buildTree(data, { rootName, sort }), [data, rootName, sort]);
  const [localView, setLocalView] = useState<string | null>(null);
  const viewId = viewProp !== undefined ? viewProp : localView;
  const view = (viewId && findNode(tree, viewId)) || tree;
  const wrap = useRef<HTMLDivElement>(null);
  const stage = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const plotWidth = useWidth(stage);
  // Narrow: the list moves under the rings first (CSS), then a ring goes (below 360px).
  const levels = width > 0 && width < 360 ? 1 : compact ? Math.min(2, levelsProp) : levelsProp;
  const showList = list && !compact;
  const showCrumbs = breadcrumb ?? !compact;
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const nothing = empty || (!loading && !error && tree.value <= 0);
  const status = loading ? "loading" : error ? "error" : nothing ? "empty" : null;

  /* ——— Colour ——— */
  const family = useMemo(() => {
    const map = new Map<string, Rgb>();
    tree.children.forEach((top, i) =>
      map.set(top.key, cssToRgb(familyColour(config, top.key, i, theme)) ?? FALLBACK),
    );
    return map;
  }, [tree, config, theme]);
  const tintOf = (node: TreeNode) => familyTint(node, family.get(node.family) ?? FALLBACK, theme);
  const cssOf = (node: TreeNode) => {
    const [r, g, b] = tintOf(node);
    return `rgb(${Math.round(r * 255)} ${Math.round(g * 255)} ${Math.round(b * 255)})`;
  };

  /* ——— Arcs in view ——— */
  const arcs = useMemo(
    () => (status ? [] : sunburstLayout(view, { levels })),
    [view, levels, status],
  );
  const perLevel = Math.max(0, ...SLOTS.map((s) => arcs.filter((a) => a.level === s + 1).length));
  const outerLevel = Math.max(0, ...arcs.map((a) => a.level));

  /* ——— Style and tilt ——— */
  const style = resolveStyle({
    geometry: "circular",
    marks: ["solid"],
    measure: "share",
    segments: perLevel,
    density,
    heightMeaning,
    material,
    view: tiltProp,
  });
  const [localTilt, setLocalTilt] = useState<View | null>(null);
  const [glassOk, setGlassOk] = useState(true);
  const canTilt =
    style.tilt !== "never" && glassOk && style.materials.solid === "glass" && !compact;
  const viewMode: View = canTilt ? (tiltProp ?? localTilt ?? style.view) : "flat";
  const tilted = viewMode === "tilt";
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    // A sunburst's outer ring is detail by design; the donut's "too many segments" doesn't apply.
    for (const warning of style.warnings)
      if (warning.rule !== "too-many-segments") console.warn(`[Sunburst] ${warning.message}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [style.warnings.map((w) => w.rule).join()]);

  /* ——— Geometry ——— */
  const geometryOf = useCallback(
    (w: number, h: number): Geometry => {
      const outer = Math.max(30, Math.min(w / 2 - 8, h / 2 - 10, 240));
      const cx = w / 2,
        cy = h / 2;
      const hole = levels >= 3 ? 0.3 : 0.4;
      const rings = sunburstRings(outer, levels, { hole, gap: RING_GAP });
      // Tilted, slabs carry pins in a row above the rings and a row below them; the camera frames
      // the rings between the two, allowing for the tallest slab, which turns to the back.
      const most = Math.max(40, Math.min(w * 0.36, h * 0.45, 240));
      const riseOf = (outer: number) => {
        const widest = Math.max(
          ...sunburstRings(outer, levels, { hole, gap: RING_GAP }).map((r) => r.width),
        );
        return Math.min(widest * 1.6, outer * 0.55) / outer;
      };
      const framed = framePinned(h, {
        rise: riseOf(most),
        elevation: 0.52,
        distance: 3.6,
        max: most,
      });
      const tiltOuter = Math.max(40, framed.outer);
      const tiltRings = sunburstRings(tiltOuter, levels, { hole, gap: RING_GAP });
      const widest = Math.max(...tiltRings.map((r) => r.width));
      const high = Math.min(widest * 1.6, tiltOuter * 0.55);
      return {
        cx,
        cy,
        outer,
        rings,
        tilt: {
          rings: tiltRings,
          low: Math.min(widest * 0.35, 14),
          high,
          camera: {
            tilt: 1,
            elevation: 0.52,
            distance: round(tiltOuter * 3.6),
            anchor: { x: cx, y: round(Math.min(h * 0.7, framed.y)) },
          },
        },
      };
    },
    [levels],
  );

  /* ——— Heights for the tilted view ——— */
  const heights = useMemo(() => {
    const map = new Map<string, number>();
    if (heightMeaning === "none") return map;
    const g = geometryOf(plotWidth || 600, plotHeight);
    if (heightMeaning === "second-measure") {
      const hs = measureHeights(
        arcs.map((a) => a.node.measure),
        g.tilt.low,
        g.tilt.high,
      );
      arcs.forEach((a, i) => map.set(a.id, hs[i]));
    } else
      arcs.forEach((a) =>
        map.set(
          a.id,
          g.tilt.high - ((a.level - 1) / Math.max(1, levels)) * (g.tilt.high - g.tilt.low),
        ),
      );
    return map;
  }, [arcs, heightMeaning, geometryOf, plotWidth, plotHeight, levels]);
  const turn = useMemo(() => {
    let back: SunburstArc | null = null;
    for (const a of arcs)
      if (
        a.level === outerLevel &&
        (!back || (heights.get(a.id) ?? 0) > (heights.get(back.id) ?? 0))
      )
        back = a;
    return back ? -back.mid : 0;
  }, [arcs, heights, outerLevel]);

  /* ——— Drilling ——— */
  const transition = useRef<Transition | null>(null);
  const pendingFocus = useRef<string | null>(null);
  /** Bring a part to the centre. Every ring is one continuous glass canvas, so nothing replays:
   * parts that stay (a part's children moving to the inner ring) spring to their new angles and
   * slide to their new radius, parts that leave drain out, and parts that arrive fill in, from
   * beyond the edge going in or from the hole coming back out. */
  function drillTo(target: TreeNode, focusAfter?: TreeNode) {
    if (target === view || (!target.children.length && target !== tree)) return;
    transition.current = { at: clock(), from: view, to: target };
    pendingFocus.current = focusAfter?.id ?? null;
    if (viewProp === undefined) setLocalView(target === tree ? null : target.id);
    onViewChange?.(target === tree ? null : target.id);
    setActive(null);
  }
  useEffect(() => {
    const id = pendingFocus.current;
    if (!id) return;
    pendingFocus.current = null;
    const index = arcs.findIndex((a) => a.id === id);
    if (index >= 0) setActive(index);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  /* ——— Focus: the path from the centre to the arc in focus ——— */
  const focusArc = active !== null ? (arcs[active] ?? null) : null;
  const litOf = (arc: SunburstArc) => {
    if (!focusArc) return 1;
    if (within(focusArc.node, arc.node)) return 1;
    if (within(arc.node, focusArc.node)) return 0.6;
    return tilted ? 0.32 : 0;
  };

  /* ——— Every ring on one continuous glass canvas ——— */
  const ringLayout = (w: number, h: number): RingLayout => {
    const g = geometryOf(w, h);
    const fallback = { radius: 10, width: 4, inner: 8, outer: 12 };
    const outerRing = g.rings[g.rings.length - 1] ?? fallback;
    const tiltOuter = g.tilt.rings[g.tilt.rings.length - 1] ?? outerRing;
    const widths = g.rings.map((r) => r.width),
      tiltWidths = g.tilt.rings.map((r) => r.width);
    // A part arriving on a drill slides in from beyond the edge (going in) or grows from the hole
    // (coming back out) while it sweeps in.
    const t = transition.current;
    const tracks = sunburstTracks(arcs, g.rings, g.tilt.rings, {
      goingIn: t ? t.to.depth > t.from.depth : true,
      outer: g.outer,
    });
    return {
      ring: {
        cx: g.cx,
        cy: g.cy,
        radius: outerRing.radius,
        width: outerRing.width,
        depth: Math.max(...widths, 4) * 0.7,
        gap: RING_GAP,
        bevel: Math.min(3, Math.min(...widths) * 0.08),
      },
      tilt: {
        radius: tiltOuter.radius,
        width: tiltOuter.width,
        depth: Math.max(...tiltWidths, 4) * 0.6,
        camera: g.tilt.camera,
        low: g.tilt.low,
        gap: RING_GAP + 1,
        bevel: Math.min(3, Math.min(...tiltWidths) * 0.08),
      },
      view: viewMode,
      turn,
      sweep: { from: 0, span: TAU },
      continuous: true,
      marks: arcs.map(
        (arc, i): RingMark => ({
          key: arc.id,
          start: arc.start,
          end: arc.end,
          tint: tintOf(arc.node),
          lit: litOf(arc),
          height: heights.get(arc.id) ?? (g.tilt.low + g.tilt.high) / 2.4,
          delay: (arc.level - 1) * 0.22,
          ...tracks[i],
        }),
      ),
    };
  };
  const {
    available: ringsAvailable,
    box: ringsBox,
    canvas: ringsCanvas,
    frame: ringsFrame,
    pick: ringsPick,
    svg: ringsSvg,
  } = useRingMarks({
    glass: createRingGlass,
    theme,
    replay,
    material: style.materials.solid === "glass" ? material : "flat",
    layout: ringLayout,
    onFrame: () => place(),
  });
  // No WebGL2 for the glass: flat from here on (set while rendering, so it lands in this pass).
  if (!ringsAvailable && glassOk) setGlassOk(false);

  /* ——— The centre, the curved names, the tooltip and the pin, placed from the frames ——— */
  const centre = useRef<HTMLButtonElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const note = useRef<HTMLDivElement>(null);
  const names = useRef<SVGSVGElement>(null);
  const pinLayer = useRef<HTMLDivElement>(null);
  const pinLabels = useRef(new Map<string, HTMLDivElement>());
  const pinStems = useRef(new Map<string, SVGPolylineElement>());

  function place() {
    const base = ringsFrame.current;
    if (!base || status) return;
    const { width: w, height: h, camera, phase } = base;
    const g = geometryOf(w, h);
    const t = transition.current;
    const settling = t ? (clock() - t.at) / 1000 < 0.7 : false;
    const flatShown = round((1 - ease(camera / 0.3)) * (settling ? 0 : 1));
    const tiltShown = round(ease((phase - 0.6) / 0.32));

    // The centre reading follows the floor's centre and fades as the camera rises.
    if (centre.current) {
      const at = base.project(g.cx, g.cy);
      centre.current.style.left = `${at.x}px`;
      centre.current.style.top = `${at.y}px`;
      centre.current.style.opacity = String(round(1 - ease((camera - 0.05) / 0.35)));
      centre.current.dataset.placed = "";
      const hole = (g.rings[0]?.inner ?? 40) * 2 - 12;
      centre.current.style.maxWidth = `${Math.max(40, hole)}px`;
    }
    if (note.current) note.current.style.opacity = String(tiltShown);
    if (names.current) names.current.style.opacity = String(flatShown);

    // Flat, the tooltip sits out past the rings along the arc in focus; tilted, the slabs' pins
    // carry the reading.
    if (tip.current && focusArc && camera <= 0.02) {
      const bounds = { left: 4, top: 4, right: w - 4, bottom: h - 4 };
      const outer = g.rings[outerLevel - 1]?.outer ?? g.outer;
      placeTooltip(tip.current, bounds, bounds, {
        prefer: "outward",
        ring: { cx: g.cx, cy: g.cy, outer: outer + 4, angle: focusArc.mid },
      });
    }
    if (canTilt) placePins(base, tiltShown);
  }

  /** Tilted, the largest few of the outer ring's slabs (and the slab in focus, on any ring) carry
   * pins: back slabs in a row above the rings, front slabs in a row below them, each on a vertical
   * stem. */
  function placePins(base: RingFrame, shown: number) {
    const { width: w, height: h } = base;
    const settled = Math.abs(wrapAngle(base.turn - turn)) < 0.03;
    const live = base.segments.filter((s) => s.end - s.start > 1e-4);
    const extent = slabExtent(base.at, live);
    /** An inner ring's front is hidden behind the outer ring, so its pin rises from the back
     * wherever it has a stretch there. */
    const backShare = (s: { start: number; end: number }) => {
      let n = 0;
      for (let k = 0; k < 24; k++)
        if (Math.cos(s.start + ((s.end - s.start) * (k + 0.5)) / 24) > 0) n++;
      return n / 24;
    };
    const requests: PinRequest[] = arcs.map((arc, i) => {
      const segment = base.segments.find((s) => s.key === arc.id);
      const element = pinLabels.current.get(arc.id);
      const focus = active === i;
      const inner = arc.level !== outerLevel;
      const anchor =
        segment && (!inner || focus)
          ? slabPin(base.at, segment, {
              side: inner && backShare(segment) >= 0.15 ? "up" : undefined,
            })
          : null;
      return {
        id: arc.id,
        side: anchor?.side ?? "up",
        x: anchor?.x ?? 0,
        y: anchor?.y ?? 0,
        ridge: anchor?.ridge,
        width: element?.offsetWidth ?? 0,
        height: element?.offsetHeight ?? 0,
        priority: anchor ? (focus ? Infinity : 1 + shareOf(arc.node.value, view.value)) : 0,
      };
    });
    const placed = layoutPinLabels(requests, {
      // Clear of the height note and the view switch along the top.
      bounds: { left: 4, top: 30, right: w - 4, bottom: h - 2 },
      ceiling: extent.ceiling,
      floor: extent.floor,
      // The list beside the rings names every part, so the pins keep to the largest few.
      limit: w < 520 ? 3 : 5,
    });
    placed.forEach((spot, i) => {
      const id = arcs[i].id;
      const element = pinLabels.current.get(id);
      const line = pinStems.current.get(id);
      const visible = spot.visible && settled && shown > 0;
      if (element) {
        // A pin the layout drops waits inside the plot: parked off its edge (an inner slab's has no
        // anchor, so it sits at x 0), its transparent box would still widen the scroll area of a
        // container that clips the chart.
        const fit = (v: number, size: number, room: number) =>
          spot.visible ? v : Math.max(0, Math.min(v, room - size));
        const left = fit(spot.left, element.offsetWidth, w),
          top = fit(spot.top, element.offsetHeight, h);
        element.style.transform = `translate(${round(left)}px, ${round(top)}px)`;
        element.dataset.shown = String(visible);
        element.style.visibility = "visible";
      }
      if (line) {
        line.setAttribute("points", pinPoints(spot.points));
        line.dataset.shown = String(visible);
      }
    });
    if (pinLayer.current) pinLayer.current.style.opacity = String(shown);
  }

  /** The arc under a point: by ring and angle flat; tilted, the slab the ray meets first, which
   * may be an outer ring's front edge standing before an inner slab. */
  function pick(x: number, y: number): number | null {
    if (status) return null;
    const base = ringsFrame.current;
    if (!base || base.camera <= 0.01) {
      const g = geometryOf(base?.width ?? plotWidth, base?.height ?? plotHeight);
      return arcAt(arcs, g.rings, g.cx, g.cy, x, y);
    }
    const hit = ringsPick(x, y);
    const key = hit === null ? undefined : base.segments[hit]?.key;
    const index = arcs.findIndex((a) => a.id === key);
    return index >= 0 ? index : null;
  }

  /* ——— Words ——— */
  const nameNode = (node: TreeNode) => (node === tree ? rootName : nameOf(config, node));
  const speak = (node: TreeNode) =>
    describe?.(node) ??
    `${nameNode(node)}: ${plainValue(node.value, format)}, ${plainShare(shareOf(node.value, node.parent?.value ?? tree.value))} of ${node.parent ? nameNode(node.parent) : rootName}, ${plainShare(shareOf(node.value, tree.value))} of the total.` +
      (node.measure !== undefined && heightMeaning === "second-measure"
        ? ` ${measureLabel ?? "Change"} ${plainValue(node.measure, measureFormat)}.`
        : "") +
      (node.children.length ? " Press Enter to bring it to the centre." : "");

  const rows: TooltipRow[] = focusArc
    ? [
        {
          label: words.value,
          color: cssOf(focusArc.node),
          value: <Figure value={focusArc.node.value} {...format} className={roles.figureS} />,
        },
        ...(focusArc.node.parent && focusArc.node.parent !== tree
          ? [
              {
                label: <span translate={focusArc.node.parent.translate === false ? "no" : undefined}>{words.of(nameNode(focusArc.node.parent))}</span>,
                color: cssOf(focusArc.node.parent),
                muted: true,
                value: (
                  <Figure
                    value={shareOf(focusArc.node.value, focusArc.node.parent.value)}
                    kind="percent"
                    decimals={1}
                    className={`${roles.figureS} ${mutedText}`}
                  />
                ),
              },
            ]
          : []),
        {
          label: words.ofTotal,
          color: "var(--chart-ink-3)",
          muted: true,
          value: (
            <Figure
              value={shareOf(focusArc.node.value, tree.value)}
              kind="percent"
              decimals={1}
              className={`${roles.figureS} ${mutedText}`}
            />
          ),
        },
      ]
    : [];

  /* ——— Names curved along the inner rings (the list names the outer one) ——— */
  const g = geometryOf(plotWidth || 600, plotHeight);
  const curved =
    labels === "none" || status || !plotWidth
      ? []
      : arcs.flatMap((arc) => {
          if (!(arc.level < outerLevel || outerLevel === 1)) return [];
          const ring = g.rings[arc.level - 1];
          const name = nameNode(arc.node);
          if (
            !ring ||
            !arcTextFits(arc.end - arc.start, ring.radius, textWidth(name, NAME_SIZE), {
              band: ring.width,
              size: NAME_SIZE,
              pad: 10,
            })
          )
            return [];
          return [
            { arc, name, ...arcTextPath(g.cx, g.cy, ring.radius, arc.start, arc.end, NAME_SIZE) },
          ];
        });
  const uid = `sb${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;

  const centreNode = focusArc?.node ?? view;
  const arrowKeys = ["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"] as const;
  const isArrow = (key: string): key is (typeof arrowKeys)[number] =>
    (arrowKeys as readonly string[]).includes(key);
  const groups = arcs
    .map((arc, index) => ({ arc, index }))
    .filter(({ arc }) => arc.level === 1 && arc.end - arc.start > 1e-9);

  return (
    <ChartScope theme={theme} className={className}>
      <div ref={wrap} className={`${styles.chart} ${styles.sunWrap}`}>
        {showCrumbs && !status && (
          <Breadcrumb
            path={pathTo(view)}
            name={nameNode}
            onSelect={(node) => drillTo(node, view)}
          />
        )}
        <div className={styles.sunGrid} data-list={showList && !status}>
          <div
            ref={stage}
            className={styles.stage}
            onClickCapture={(event) => {
              if (status) return;
              const target = event.target as HTMLElement;
              if (target.closest(`.${styles.centreButton}`)) return;
              const plot = target.closest('[role="group"]') as HTMLElement | null;
              if (!plot) return;
              const r = plot.getBoundingClientRect();
              const index = pick(event.clientX - r.left, event.clientY - r.top);
              if (index === null || !arcs[index].node.children.length) return;
              event.stopPropagation();
              drillTo(arcs[index].node);
            }}
            onKeyDownCapture={(event) => {
              if (status || !arcs.length) return;
              if (isArrow(event.key)) {
                event.preventDefault();
                event.stopPropagation();
                setActive(sunburstStep(arcs, active, event.key));
              } else if (
                (event.key === "Enter" || event.key === " ") &&
                focusArc?.node.children.length
              ) {
                event.preventDefault();
                event.stopPropagation();
                drillTo(focusArc.node);
              } else if ((event.key === "Escape" || event.key === "Backspace") && view !== tree) {
                event.preventDefault();
                event.stopPropagation();
                drillTo(view.parent ?? tree, view);
              }
            }}
          >
            <ChartFrame
              credit={<LiquidCredit />}
              theme={theme}
              height={plotHeight}
              insets={{ left: 0, right: 0, top: 0, bottom: 0 }}
              count={status ? 0 : arcs.length}
              active={status ? null : active}
              onActiveChange={setActive}
              pick={(x, y) => pick(x, y)}
              label={label}
              help={
                status
                  ? undefined
                  : "Left and Right move round a ring, Up and Down between rings. Click an arc, or press Enter, to bring it to the centre; Escape or a click on the centre goes back."
              }
              describe={(index) => (arcs[index] ? speak(arcs[index].node) : "")}
              table={{
                caption: `${label}: ${nameNode(view)}`,
                columns: [words.part, words.value, words.ofParent, words.ofTotal],
                rows: arcs.map((a) => [
                  a.level > 1 && a.node.parent
                    ? `${nameNode(a.node.parent)} · ${nameNode(a.node)}`
                    : nameNode(a.node),
                  plainValue(a.node.value, format),
                  plainShare(shareOf(a.node.value, a.node.parent?.value ?? tree.value)),
                  plainShare(shareOf(a.node.value, tree.value)),
                ]),
              }}
            >
              {/* Every ring in one glass canvas, so tilted slabs stand in true depth order. */}
              <div ref={ringsBox} className={styles.ringLayer}>
                <svg ref={ringsSvg} className={styles.layer} aria-hidden="true" />
                <canvas ref={ringsCanvas} className={styles.canvas} aria-hidden="true" />
              </div>
              {status === "loading" && (
                <ChartState kind="loading" shape="ring" ring={{ inner: 0.4 }} />
              )}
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
              {!status && curved.length > 0 && (
                <svg
                  ref={names}
                  className={`${styles.layer} ${styles.arcNames}`}
                  aria-hidden="true"
                >
                  <defs>
                    {curved.map((c) => (
                      <path key={c.arc.id} id={`${uid}-${c.arc.id}`} d={c.d} />
                    ))}
                  </defs>
                  {curved.map((c) => (
                    <text
                      key={c.arc.id}
                      {...{ translate: c.arc.node.translate === false ? "no" : undefined }}
                      className={roles.micro}
                      data-dim={focusArc !== null && litOf(c.arc) < 1}
                    >
                      <textPath href={`#${uid}-${c.arc.id}`} startOffset="50%" textAnchor="middle">
                        {c.name}
                      </textPath>
                    </text>
                  ))}
                </svg>
              )}
              {!status && canTilt && (
                <div
                  ref={pinLayer}
                  className={styles.layer}
                  style={{ opacity: 0 }}
                  aria-hidden="true"
                >
                  <svg className={pins.stems} aria-hidden="true">
                    {arcs.map((arc, i) => (
                      <polyline
                        key={arc.id}
                        ref={(element) => {
                          if (element) pinStems.current.set(arc.id, element);
                          else pinStems.current.delete(arc.id);
                        }}
                        data-active={active === i}
                        data-dim={focusArc !== null && active !== i}
                        data-shown="false"
                      />
                    ))}
                  </svg>
                  {arcs.map((arc, i) => (
                    <div
                      key={arc.id}
                      ref={(element) => {
                        if (element) pinLabels.current.set(arc.id, element);
                        else pinLabels.current.delete(arc.id);
                      }}
                      className={pins.label}
                      data-active={active === i}
                      data-dim={focusArc !== null && active !== i}
                      data-shown="false"
                    >
                      <Figure value={arc.node.value} {...format} className={roles.figureS} />
                      <span translate={arc.node.translate === false ? "no" : undefined} className={`${pins.name} ${roles.caption}`}>{nameNode(arc.node)}</span>
                      {heightMeaning === "second-measure" && arc.node.measure !== undefined && (
                        <Figure
                          value={arc.node.measure}
                          {...measureFormat}
                          className={`${pins.measure} ${roles.micro}`}
                        />
                      )}
                    </div>
                  ))}
                </div>
              )}
              {!status && canTilt && heightMeaning !== "none" && (
                <HeightNote
                  ref={note}
                  meaning={heightMeaning}
                  measureLabel={measureLabel}
                  shown={tilted}
                />
              )}
              {!status && (
                <button
                  ref={centre}
                  type="button"
                  tabIndex={-1}
                  className={styles.centreButton}
                  data-drilled={view !== tree}
                  aria-label={
                    view !== tree ? `Back to ${nameNode(view.parent ?? tree)}` : undefined
                  }
                  onClick={() => view !== tree && drillTo(view.parent ?? tree, view)}
                >
                  <span
                    translate={centreNode.translate === false ? "no" : undefined}
                    className={`${styles.centreCaption} ${compact ? roles.micro : roles.caption}`}
                  >
                    {view !== tree && !focusArc && <Chevron direction="left" />}
                    {nameNode(centreNode)}
                  </span>
                  <Figure
                    value={centreNode.value}
                    {...format}
                    className={`${compact ? roles.figureM : density === "hero" ? roles.figureXL : roles.figureL} ${styles.centreValue}`}
                  />
                  {focusArc && !compact && (
                    <Figure
                      value={shareOf(focusArc.node.value, view.value)}
                      kind="percent"
                      decimals={1}
                      className={`${styles.centreShare} ${roles.caption}`}
                    />
                  )}
                </button>
              )}
              {!status && tooltip && focusArc && !tilted && (
                <ChartTooltip
                  ref={tip}
                  title={
                    focusArc.level > 1 && focusArc.node.parent ? (
                      <>
                        <span translate={focusArc.node.parent.translate === false ? "no" : undefined}>{nameNode(focusArc.node.parent)}</span> ·{" "}
                        <span translate={focusArc.node.translate === false ? "no" : undefined} className={styles.tipStrong}>{nameNode(focusArc.node)}</span>
                      </>
                    ) : (
                      <span translate={focusArc.node.translate === false ? "no" : undefined}>{nameNode(focusArc.node)}</span>
                    )
                  }
                  rows={rows}
                  footer={
                    heightMeaning === "second-measure" && focusArc.node.measure !== undefined ? (
                      <Delta value={focusArc.node.measure}>
                        {plainValue(focusArc.node.measure, measureFormat)}
                        {measureLabel ? ` · ${measureLabel}` : ""}
                      </Delta>
                    ) : (
                      partsFoot(focusArc.node)
                    )
                  }
                />
              )}
            </ChartFrame>
            {canTilt && viewSwitch && !status && (
              <ViewSwitch
                available
                view={viewMode}
                onChange={(next) => {
                  setLocalTilt(next);
                  onTiltChange?.(next);
                }}
                label={`${label}: view`}
                className={styles.switch}
              />
            )}
          </div>
          {showList && !status && (
            <ul className={`${styles.partList} ${roles.caption}`} aria-label={`${label}: parts`}>
              {groups.map(({ arc, index }) => {
                const kids = arcs
                  .map((child, i) => ({ child, i }))
                  .filter(
                    ({ child }) => child.node.parent === arc.node && child.end - child.start > 1e-9,
                  );
                return (
                  <li key={arc.id} className={styles.partGroup}>
                    <div
                      className={styles.partRow}
                      data-active={active === index}
                      data-dim={focusArc !== null && litOf(arc) === 0}
                      onPointerEnter={() => setActive(index)}
                      onPointerLeave={() => setActive(null)}
                      onClick={() => arc.node.children.length && drillTo(arc.node)}
                    >
                      <span
                        className={styles.groupSwatch}
                        style={{ background: cssOf(arc.node) }}
                      />
                      <span translate={arc.node.translate === false ? "no" : undefined} className={`${styles.partName} ${roles.label}`}>
                        {nameNode(arc.node)}
                      </span>
                      <Figure
                        value={shareOf(arc.node.value, view.value)}
                        kind="percent"
                        decimals={1}
                        className={`${styles.partShare} ${roles.figureS}`}
                      />
                    </div>
                    {kids.length > 0 && (
                      <ul className={styles.partKids}>
                        {kids.map(({ child, i }) => (
                          <li
                            key={child.id}
                            className={styles.partKid}
                            data-active={active === i}
                            data-dim={focusArc !== null && litOf(child) === 0}
                            onPointerEnter={() => setActive(i)}
                            onPointerLeave={() => setActive(null)}
                          >
                            <span
                              className={styles.kidSwatch}
                              style={{ background: cssOf(child.node) }}
                            />
                            <span translate={child.node.translate === false ? "no" : undefined} className={styles.partName}>{nameNode(child.node)}</span>
                            <Figure
                              value={shareOf(child.node.value, view.value)}
                              kind="percent"
                              decimals={1}
                              className={styles.partShare}
                            />
                          </li>
                        ))}
                      </ul>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      </div>
    </ChartScope>
  );
}
