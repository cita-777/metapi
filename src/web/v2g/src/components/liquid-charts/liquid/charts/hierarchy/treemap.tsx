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
  cssToRgb,
  Figure,
  figureWidth,
  formatValue,
  mutedText,
  textWidth,
  useActive,
  type ChartConfig,
  type Density,
  type LabelMode,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  Breadcrumb,
  BLOCK_SKELETON,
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
  neighbourTile,
  treemapLayout,
  unionBox,
  zoomBox,
  type Box,
  type Direction,
  type TreemapGroup,
  type TreemapTile,
} from "./treemap-layout";
import {
  treemapPresentation,
  treemapTankPolicy,
  treemapPoolPolicy,
  treemapPoolLabelFrame,
  treemapHeaderFrame,
} from "./treemap-policy";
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
import {
  bandPath,
  useLiquidBands,
  type LiquidBand,
  type LiquidBandFrame,
} from "@/components/liquid-charts/liquid/bands";
import {
  useTileMarks,
  type TileFrame,
  type TileMark,
} from "@/components/liquid-charts/liquid/cells-material/tile-marks";
import { useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { moveTip, placeBeside } from "./place";
import "./hierarchy.css";

/** The clock, for drills, effects and frames: never read while rendering. */
const clock = () => performance.now();

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-hierarchy-");

export type TreemapProps = {
  /** The parts: a root with children, or the top-level parts themselves. Leaves carry values;
   * parents are the sums of their children. */
  data: HierarchyDatum | readonly HierarchyDatum[];
  /** Colours (and names) for the top-level parts, by key. Their parts are tints of them. */
  config: ChartConfig;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  /** `tile` is a compact treemap of the top level, no headers or breadcrumb. */
  density?: Density;
  /** Levels in view: tanks holding their parts (2), or the top level alone (1). Defaults to 2,
   * and to 1 below 480px wide. */
  levels?: 1 | 2;
  /** The whole's name, at the start of the breadcrumb ("All services"). */
  rootName?: string;
  sort?: "value" | "none";
  /** The part in view (drilled into), by id; null for the whole. Controlled when passed. */
  view?: string | null;
  onViewChange?: (id: string | null) => void;
  /** The part in focus, by index in the current view. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** `auto` and `all` label every part its label fits in; `ends` the largest part of each tank;
   * `none` none (the tooltip still reads every part). */
  labels?: LabelMode;
  tooltip?: boolean;
  breadcrumb?: boolean;
  format?: HierarchyFormat;
  /** Glass tanks and liquid parts (default), or both flat. */
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  describe?: (node: TreeNode) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.49, 1];
const ARROWS: Record<string, Direction> = {
  ArrowLeft: "left",
  ArrowRight: "right",
  ArrowUp: "up",
  ArrowDown: "down",
};

type Layout = { tiles: TreemapTile[]; groups: TreemapGroup[] };
type Transition = { kind: "in" | "out"; at: number; from: TreeNode; to: TreeNode };

/** Where `node` shows in a layout: the group or tile that is it or holds it, else the union of the
 * tiles inside it. */
function regionOf(layout: Layout, node: TreeNode): Box | null {
  for (const g of layout.groups) if (within(node, g.node)) return g.box;
  for (const t of layout.tiles) if (within(node, t.node)) return t.box;
  return unionBox(layout.tiles.filter((t) => within(t.node, node)).map((t) => t.box));
}
const boxOfBand = (b: Pick<LiquidBand, "x0" | "x1" | "top" | "bottom">): Box => ({
  x: b.x0,
  y: b.top[0],
  width: b.x1 - b.x0,
  height: b.bottom[0] - b.top[0],
});
const pool = (key: string, b: Box): Pick<LiquidBand, "key" | "x0" | "x1" | "top" | "bottom"> => ({
  key,
  x0: b.x,
  x1: b.x + b.width,
  top: [b.y, b.y],
  bottom: [b.y + b.height, b.y + b.height],
});

/** A node's tiles at a size: the layout the render draws and the frames' cache both come from. */
function tilesFor(
  node: TreeNode,
  w: number,
  h: number,
  options: Omit<Parameters<typeof treemapLayout>[1], "width" | "height">,
): Layout {
  return treemapLayout(node, { width: Math.round(w), height: Math.round(h), ...options });
}

/**
 * A treemap of glass tanks holding liquid: each top-level group is an empty glass container with
 * its name and total above it, and its parts are pools of liquid inside, sized by value (squarified)
 * in tints of the group's colour. Part labels sit inside the pools they fit; the tooltip gives the
 * value and its share of the group and the whole. Click a part (or press Enter) to open its tank:
 * it zooms to fill the plot and its parts spring to their new places; the breadcrumb (or Escape)
 * leads back. Arrow keys move between neighbouring parts. Without WebGL, or with
 * `material="flat"`, the same tanks and pools draw flat.
 */
export function Treemap({
  data,
  config,
  theme: themeProp,
  height,
  density = "standard",
  levels,
  rootName = "Total",
  sort = "value",
  view: viewProp,
  onViewChange,
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  breadcrumb,
  format = { kind: "number" },
  material = "glass",
  loading = false,
  empty = false,
  error = false,
  replay = 0,
  label,
  describe,
  className,
}: TreemapProps) {
  const words = useChartWords();
  const theme = usePageTheme(themeProp);
  const tree = useMemo(() => buildTree(data, { rootName, sort }), [data, rootName, sort]);
  const [localView, setLocalView] = useState<string | null>(null);
  const viewId = viewProp !== undefined ? viewProp : localView;
  const view = (viewId && findNode(tree, viewId)) || tree;
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  // Memoized, so the layout memo below can trust its inputs not to change under it.
  const presentation = useMemo(
    () => treemapPresentation({ width, density, levels, height }),
    [width, density, levels, height],
  );
  const { compact, inView, plotHeight, gap, groupGap, header, inset } = presentation;
  const showCrumbs = breadcrumb ?? !compact;
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const [hoverGroup, setHoverGroup] = useState<string | null>(null);
  const [, nudge] = useState(0);
  const nothing = empty || (!loading && !error && tree.value <= 0);
  const status = loading ? "loading" : error ? "error" : nothing ? "empty" : null;

  /* ——— Colour: each top-level part's config colour; parts below are tints of it by rank ——— */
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

  /* ——— Layout, cached per view and size ——— */
  const cache = useRef(new Map<string, Layout>());
  useEffect(() => cache.current.clear(), [tree, inView, gap, groupGap, header, inset]);
  // The frames' layouts (a drill's before and after) come from the cache; the one the render
  // draws is memoized on its own, so render reads no ref.
  const layoutOf = (node: TreeNode, w: number, h: number): Layout => {
    const key = `${node.id}|${Math.round(w)}|${Math.round(h)}|${inView}`;
    let hit = cache.current.get(key);
    if (!hit) {
      hit = tilesFor(node, w, h, { levels: inView, gap, groupGap, header, inset });
      if (cache.current.size > 24) cache.current.clear();
      cache.current.set(key, hit);
    }
    return hit;
  };
  const shown = useMemo(
    () =>
      status
        ? { tiles: [], groups: [] }
        : tilesFor(view, width, plotHeight, { levels: inView, gap, groupGap, header, inset }),
    [status, view, width, plotHeight, inView, gap, groupGap, header, inset],
  );
  const tiles = shown.tiles;
  const groups = shown.groups;
  const indexOf = useMemo(() => new Map(tiles.map((t, i) => [t.id, i])), [tiles]);
  const flat = material === "flat";

  /* ——— Drilling: the tank opened zooms to fill and its parts spring ——— */
  const transition = useRef<Transition | null>(null);
  const pendingFocus = useRef<string | null>(null);
  const unclip = useRef(0);
  useEffect(() => () => window.clearTimeout(unclip.current), []);
  function drillTo(target: TreeNode, focusAfter?: TreeNode) {
    if (target === view) return;
    transition.current = {
      kind: within(target, view) ? "in" : "out",
      at: clock(),
      from: view,
      to: target,
    };
    pendingFocus.current = focusAfter?.id ?? null;
    // While the parts zoom, the canvases are clipped to the plot, so tanks flying in or out
    // don't cross the card's padding.
    for (const surface of [glassCanvas.current, liquidCanvas.current]) {
      if (!surface) continue;
      surface.style.clipPath = "inset(20px)";
      window.clearTimeout(unclip.current);
      unclip.current = window.setTimeout(() => {
        for (const s of [glassCanvas.current, liquidCanvas.current]) if (s) s.style.clipPath = "";
      }, 1000);
    }
    if (viewProp === undefined) setLocalView(target === tree ? null : target.id);
    onViewChange?.(target === tree ? null : target.id);
    setActive(null);
    setHoverGroup(null);
    // New pools start where they were and spring on the next frames: make sure there are some.
    requestAnimationFrame(() => requestAnimationFrame(() => nudge((n) => n + 1)));
  }
  /** What opening a part shows: its tank, or the part itself when it is a top-level part. */
  const drillTarget = (tile: TreemapTile): TreeNode | null =>
    tile.level === 2 ? tile.group : tile.drillable ? tile.node : null;

  // After going up a level, focus lands on the first part of the one we came from.
  useEffect(() => {
    const id = pendingFocus.current;
    if (!id) return;
    pendingFocus.current = null;
    const index = tiles.findIndex((t) => t.id === id || t.id.startsWith(`${id}/`));
    if (index >= 0) setActive(index);
    // Runs when the view changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  /* ——— Focus: a part's surface flares; a hovered header leaves the other tanks graphite ——— */
  const focusTile = active !== null ? (tiles[active] ?? null) : null;
  const litGroup = (group: TreeNode) => (hoverGroup && group.id !== hoverGroup ? 0 : 1);

  /** The transition in progress at this size: the layout before, and the zoom's region. */
  function zoomAt(w: number, h: number) {
    const t = transition.current;
    const age = t ? (clock() - t.at) / 1000 : Infinity;
    if (!t || age > 1.4) return null;
    const now = layoutOf(view, w, h);
    const before = layoutOf(t.from, w, h);
    const region = t.kind === "in" ? regionOf(before, t.to) : regionOf(now, t.from);
    return region
      ? { t, age, now, before, region, plot: { x: 0, y: 0, width: w, height: h } }
      : null;
  }
  /** Where something new in view starts: grown out of what held it (in its own place inside), or
   * shrunk from what its parts filled, or flying in from beyond the plot. */
  function originOf(node: TreeNode, target: Box, zoom: NonNullable<ReturnType<typeof zoomAt>>) {
    const holder = zoom.before.tiles.find((p) => within(node, p.node));
    if (holder) {
      const opened = regionOf(zoom.now, holder.node);
      return opened ? zoomBox(target, opened, holder.box) : holder.box;
    }
    return (
      unionBox(zoom.before.tiles.filter((p) => within(p.node, node)).map((p) => p.box)) ??
      zoomBox(target, zoom.region, zoom.plot)
    );
  }

  /* ——— The tanks: empty glass ——— */
  function layoutTanks(w: number, h: number): TileMark[] {
    if (status) return [];
    const now = layoutOf(view, w, h);
    const zoom = zoomAt(w, h);
    const marks: TileMark[] = [];
    const ids = new Set(now.groups.map((g) => g.id));
    if (zoom && zoom.t.kind === "in" && zoom.age < 0.9)
      for (const g of zoom.before.groups)
        if (!ids.has(g.id)) {
          // The tank opened grows past the plot's edges; the others fly out with the zoom.
          const out =
            g.node === zoom.t.to
              ? { x: -40, y: -40, width: w + 80, height: h + 80 }
              : zoomBox(g.tank, zoom.region, zoom.plot);
          marks.push({ key: g.id, ...out, tint: tintOf(g.node), lit: 1, level: 0 });
        }
    now.groups.forEach((g, i) =>
      marks.push({
        key: g.id,
        ...g.tank,
        tint: tintOf(g.node),
        ...treemapTankPolicy(i, litGroup(g.node)),
        from: zoom ? originOf(g.node, g.tank, zoom) : undefined,
      }),
    );
    return marks;
  }

  /* ——— The parts: liquid pools inside the tanks ——— */
  const emitted = useRef(new Set<string>());
  function layoutPools(w: number, h: number): LiquidBand[] {
    if (status) return [];
    const now = layoutOf(view, w, h);
    const zoom = zoomAt(w, h);
    const bands: LiquidBand[] = [];
    const ids = new Set(now.tiles.map((t) => t.id));
    if (zoom && zoom.t.kind === "in" && zoom.age < 0.9)
      for (const tile of zoom.before.tiles)
        if (!ids.has(tile.id) && !within(tile.node, zoom.t.to))
          bands.push({
            ...pool(tile.id, zoomBox(tile.box, zoom.region, zoom.plot)),
            colour: tintOf(tile.node),
            radius: 5,
            pour: "rise",
          });
    const groupOrder = new Map(now.groups.map((g, i) => [g.id, i]));
    now.tiles.forEach((tile, i) => {
      // A pool new to the canvas starts where it would have been, then springs to its place.
      const fresh = !emitted.current.has(tile.id);
      const at = fresh && zoom ? originOf(tile.node, tile.box, zoom) : tile.box;
      bands.push({
        ...pool(tile.id, at),
        colour: tintOf(tile.node),
        lit: litGroup(tile.group),
        focus: focusTile?.id === tile.id ? 1 : 0,
        ...treemapPoolPolicy(groupOrder.get(tile.group.id) ?? 0, i, compact),
      });
    });
    emitted.current = new Set(bands.map((b) => b.key));
    return bands;
  }

  const labelEls = useRef(new Map<string, HTMLDivElement>());
  const headerEls = useRef(new Map<string, HTMLDivElement>());
  const tip = useRef<HTMLDivElement>(null);
  const poolFrames = useRef<{ key: string; box: Box }[]>([]);

  function onPools(list: LiquidBandFrame[], w: number, h: number) {
    // Flat pours no pools: its labels are placed from the layout, and the liquid layer's empty
    // frames must not clear them.
    if (flat) return;
    poolFrames.current = list.map((b) => ({ key: b.key, box: boxOfBand(b) }));
    placeLabels(w, h);
  }
  function placeLabels(w: number, h: number) {
    const byKey = new Map(poolFrames.current.map((f) => [f.key, f.box]));
    const largest = new Map<string, TreemapTile>();
    for (const tile of tiles) {
      const best = largest.get(tile.group.id);
      if (!best || tile.node.value > best.node.value) largest.set(tile.group.id, tile);
    }
    for (const tile of tiles) {
      const element = labelEls.current.get(tile.id);
      const box = byKey.get(tile.id);
      if (!element) continue;
      if (!box) {
        element.dataset.fit = "none";
        continue;
      }
      const isActive = focusTile?.id === tile.id;
      const wanted =
        labels === "none"
          ? false
          : labels === "ends"
            ? largest.get(tile.group.id)?.id === tile.id
            : true;
      const frame = treemapPoolLabelFrame(
        box,
        tile.box,
        {
          name: textWidth(nameOf(config, tile.node), 13) + 2,
          figure: figureWidth(formatValue(tile.node.value, format), 14) + 2,
        },
        wanted || isActive,
      );
      element.dataset.fit = frame.fit;
      element.style.transform = frame.transform;
      element.style.maxWidth = frame.maxWidth;
      element.style.visibility = "visible";
    }
    if (tip.current && focusTile) {
      const box = byKey.get(focusTile.id) ?? focusTile.box;
      moveTip(
        tip.current,
        placeBeside({ width: tip.current.offsetWidth, height: tip.current.offsetHeight }, box, {
          x: 4,
          y: 4,
          width: w - 8,
          height: h - 8,
        }),
      );
    }
  }
  function onTanks(list: TileFrame[]) {
    // Each header rides the top of its tank.
    const byKey = new Map(list.map((f) => [f.key, f.box]));
    for (const group of groups) {
      const element = headerEls.current.get(group.id);
      const box = byKey.get(group.id);
      if (!element) continue;
      if (!group.header || !box) {
        element.dataset.shown = "false";
        continue;
      }
      const frame = treemapHeaderFrame(box, {
        name: textWidth(nameNode(group.node), 13),
        figure: figureWidth(formatValue(group.node.value, format), 12.5),
      });
      element.dataset.compact = String(frame.compact);
      element.dataset.shown = "true";
      element.style.transform = frame.transform;
      element.style.width = frame.width;
      element.style.height = frame.height;
      element.style.visibility = "visible";
    }
  }

  const {
    box,
    canvas: glassCanvas,
    svg,
  } = useTileMarks({
    theme,
    replay,
    material: flat ? "flat" : "glass",
    layout: layoutTanks,
    onFrame: onTanks,
  });
  const {
    available: liquidAvailable,
    box: liquidBox,
    canvas: liquidCanvas,
  } = useLiquidBands({
    theme,
    replay,
    layout: flat ? () => [] : layoutPools,
    onFrame: onPools,
  });
  const liquidOn = liquidAvailable && !flat;

  /** The part under a point, from the frame on screen. */
  function pickTile(x: number, y: number): number | null {
    const source = liquidOn ? poolFrames.current : tiles.map((t) => ({ key: t.id, box: t.box }));
    for (const frame of source) {
      const index = indexOf.get(frame.key);
      if (index === undefined) continue;
      const b = frame.box;
      if (x >= b.x - 2 && x <= b.x + b.width + 2 && y >= b.y - 2 && y <= b.y + b.height + 2)
        return index;
    }
    return null;
  }
  const boxesNow = () =>
    tiles.map((t) => poolFrames.current.find((f) => f.key === t.id)?.box ?? t.box);

  // Without the liquid canvas, labels still need placing (from the layout itself).
  useEffect(() => {
    if (liquidOn || status) return;
    poolFrames.current = tiles.map((t) => ({ key: t.id, box: t.box }));
    placeLabels(width, plotHeight);
  });

  /* ——— Words: tooltip, reading aloud, the table ——— */
  const total = tree.value;
  const nameNode = (node: TreeNode) => (node === tree ? rootName : nameOf(config, node));
  const speak = (node: TreeNode) =>
    describe?.(node) ??
    `${node.parent && node.parent !== tree ? `${nameNode(node.parent)}, ` : ""}${nameNode(node)}: ${plainValue(node.value, format)}, ${plainShare(shareOf(node.value, node.parent?.value ?? total))} of ${node.parent ? nameNode(node.parent) : rootName}, ${plainShare(shareOf(node.value, total))} of the total.${node.children.length ? ` ${node.children.length} parts; press Enter to open.` : ""}`;

  const focusRows: TooltipRow[] = focusTile
    ? [
        {
          label: words.value,
          color: cssOf(focusTile.node),
          value: <Figure value={focusTile.node.value} {...format} className={roles.figureS} />,
        },
        ...(focusTile.node.parent && focusTile.node.parent !== tree
          ? [
              {
                label: <span translate={focusTile.node.parent.translate === false ? "no" : undefined}>{words.of(nameNode(focusTile.node.parent))}</span>,
                color: cssOf(focusTile.node.parent),
                muted: true,
                value: (
                  <Figure
                    value={shareOf(focusTile.node.value, focusTile.node.parent.value)}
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
              value={shareOf(focusTile.node.value, total)}
              kind="percent"
              decimals={1}
              className={`${roles.figureS} ${mutedText}`}
            />
          ),
        },
      ]
    : [];
  const tableRows = tiles.map((t) => [
    t.level === 2 ? `${nameNode(t.group)} · ${nameNode(t.node)}` : nameNode(t.node),
    plainValue(t.node.value, format),
    plainShare(shareOf(t.node.value, t.node.parent?.value ?? total)),
    plainShare(shareOf(t.node.value, total)),
  ]);

  return (
    <ChartScope theme={theme} className={className}>
      <div ref={wrap} className={styles.chart}>
        {showCrumbs && !status && (
          <Breadcrumb
            path={pathTo(view)}
            name={nameNode}
            onSelect={(node) => drillTo(node, view)}
          />
        )}
        <div
          className={styles.stage}
          onClickCapture={(event) => {
            if (status || !box.current?.contains(event.target as Node)) return;
            const r = box.current.getBoundingClientRect();
            const index = pickTile(event.clientX - r.left, event.clientY - r.top);
            const target = index === null ? null : drillTarget(tiles[index]);
            if (!target) return;
            // Opening a tank is the click's job here; don't also pin the part.
            event.stopPropagation();
            drillTo(target);
          }}
          onKeyDownCapture={(event) => {
            if (status || !tiles.length) return;
            const direction = ARROWS[event.key];
            if (direction) {
              event.preventDefault();
              event.stopPropagation();
              setActive(active === null ? 0 : neighbourTile(boxesNow(), active, direction));
            } else if ((event.key === "Enter" || event.key === " ") && focusTile) {
              const target = drillTarget(focusTile);
              if (!target) return;
              event.preventDefault();
              event.stopPropagation();
              drillTo(target);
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
            count={status ? 0 : tiles.length}
            active={status ? null : active}
            onActiveChange={setActive}
            plotRef={box}
            pick={(x, y) => (status ? null : pickTile(x, y))}
            label={label}
            help={
              status
                ? undefined
                : "Arrow keys move between parts. Click a part, or press Enter, to open its group; Escape goes back."
            }
            describe={(index) => (tiles[index] ? speak(tiles[index].node) : "")}
            table={{
              caption: `${label}: ${nameNode(view)}`,
              columns: [words.part, words.value, words.ofParent, words.ofTotal],
              rows: tableRows,
            }}
          >
            <svg ref={svg} className={styles.layer} aria-hidden="true" />
            <canvas ref={glassCanvas} className={styles.canvas} aria-hidden="true" />
            <div ref={liquidBox} className={styles.layer}>
              <canvas ref={liquidCanvas} aria-hidden="true" />
            </div>
            {!liquidOn && !status && (
              // No WebGL (or flat): the same pools, flat.
              <svg className={styles.layer} aria-hidden="true">
                {tiles.map((tile) => (
                  <path
                    key={tile.id}
                    className={styles.flatPool}
                    data-lit={litGroup(tile.group) > 0}
                    data-focus={focusTile?.id === tile.id}
                    d={bandPath({ ...pool(tile.id, tile.box), colour: [0, 0, 0], radius: 5 })}
                    style={{ "--pool": cssOf(tile.node) } as CSSProperties}
                  />
                ))}
              </svg>
            )}
            {status === "loading" && <ChartState kind="loading" skeleton={BLOCK_SKELETON.tiles} />}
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
              groups.map((group) => (
                <div
                  key={group.id}
                  ref={(element) => {
                    if (element) headerEls.current.set(group.id, element);
                    else headerEls.current.delete(group.id);
                  }}
                  className={styles.groupHeader}
                  data-dim={hoverGroup !== null && hoverGroup !== group.id}
                  data-active={focusTile?.group.id === group.id || hoverGroup === group.id}
                  onPointerEnter={() => setHoverGroup(group.id)}
                  onPointerLeave={() => setHoverGroup(null)}
                  onClick={(event) => {
                    event.stopPropagation();
                    drillTo(group.node);
                  }}
                >
                  <span translate={group.node.translate === false ? "no" : undefined} className={`${styles.groupName} ${roles.label}`}>
                    {nameNode(group.node)}
                  </span>
                  <Figure
                    value={group.node.value}
                    {...format}
                    className={`${styles.groupValue} ${roles.caption}`}
                  />
                  <Chevron className={styles.groupChevron} />
                </div>
              ))}
            {!status &&
              tiles.map((tile) => (
                <div
                  key={tile.id}
                  ref={(element) => {
                    if (element) labelEls.current.set(tile.id, element);
                    else labelEls.current.delete(tile.id);
                  }}
                  className={styles.poolLabel}
                  data-fit="none"
                  data-active={focusTile?.id === tile.id}
                  data-dim={hoverGroup !== null && hoverGroup !== tile.group.id}
                  aria-hidden="true"
                >
                  <span translate={tile.node.translate === false ? "no" : undefined} className={`${styles.poolName} ${roles.label}`}>{nameNode(tile.node)}</span>
                  <Figure
                    value={tile.node.value}
                    {...format}
                    className={`${styles.poolValue} ${roles.figureS}`}
                  />
                </div>
              ))}
            {!status && tooltip && focusTile && (
              <ChartTooltip
                ref={tip}
                title={
                  focusTile.level === 2 ? (
                    <>
                      <span translate={focusTile.group.translate === false ? "no" : undefined}>{nameNode(focusTile.group)}</span> ·{" "}
                      <span translate={focusTile.node.translate === false ? "no" : undefined} className={styles.tipStrong}>{nameNode(focusTile.node)}</span>
                    </>
                  ) : (
                    <span translate={focusTile.node.translate === false ? "no" : undefined}>{nameNode(focusTile.node)}</span>
                  )
                }
                rows={focusRows}
                footer={partsFoot(focusTile.node)}
              />
            )}
          </ChartFrame>
        </div>
      </div>
    </ChartScope>
  );
}
