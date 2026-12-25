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
  arrived,
  ChartFrame,
  ChartScope,
  ChartState,
  ChartTooltip,
  cssToRgb,
  Figure,
  figureWidth,
  formatValue,
  mutedText,
  resolveStyle,
  textWidth,
  useActive,
  type ChartConfig,
  type Density,
  type DotFrame,
  type DotMark,
  type LabelMode,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  Breadcrumb,
  BLOCK_SKELETON,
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
import {
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import { circleAt, neighbourCircle, packLayout, packZoom, type PackCircle } from "./pack-layout";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { arcTextFits, arcTextPath } from "./arc-text";
import { useDotMarks } from "@/components/liquid-charts/liquid/dots";
import { moveTip, placeBeside } from "./place";
import "./hierarchy.css";

/** The clock, for drills, effects and frames: never read while rendering. */
const clock = () => performance.now();

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-hierarchy-");

export type CirclePackProps = {
  data: HierarchyDatum | readonly HierarchyDatum[];
  /** Colours for the top-level parts, by key; their parts are tints of them. */
  config: ChartConfig;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** Levels in view: groups holding their parts (2, the default), or the top level alone (1). */
  levels?: 1 | 2;
  rootName?: string;
  sort?: "value" | "none";
  view?: string | null;
  onViewChange?: (id: string | null) => void;
  /** The circle in focus, by index: groups before their parts. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  labels?: LabelMode;
  tooltip?: boolean;
  breadcrumb?: boolean;
  format?: HierarchyFormat;
  /** Glass beads (default) or flat discs. */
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
type Transition = { at: number; from: TreeNode; to: TreeNode };

/** A node's circles at a size: the pack the render draws and the frames' cache both come from. */
function packFor(node: TreeNode, w: number, h: number, levels: number, compact: boolean) {
  return packLayout(node, {
    width: Math.round(w),
    height: Math.round(h),
    levels,
    padding: compact ? 2.5 : 5,
    // A clear band inside each group's rim for its curved name.
    rim: compact ? 3 : 17,
  });
}

/**
 * A circle pack in round glass beads: each part a bead whose area is its value, packed inside its
 * group's bead, an empty glass shell that holds them. Labels sit inside the beads they fit; the
 * tooltip gives the value and its share of the group and the whole. Click a group (or one of its
 * beads, or press Enter) to zoom into it; the breadcrumb, a click on the background or Escape goes
 * back. Beads spring between levels. Without WebGL, or with `material="flat"`, the beads are flat
 * discs with the same behaviour.
 */
export function CirclePack({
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
  material,
  loading = false,
  empty = false,
  error = false,
  replay = 0,
  label,
  describe,
  className,
}: CirclePackProps) {
  const words = useChartWords();
  const theme = usePageTheme(themeProp);
  const compact = density === "tile";
  const plotHeight = height ?? (compact ? 180 : density === "hero" ? 440 : 360);
  const tree = useMemo(() => buildTree(data, { rootName, sort }), [data, rootName, sort]);
  const [localView, setLocalView] = useState<string | null>(null);
  const viewId = viewProp !== undefined ? viewProp : localView;
  const view = (viewId && findNode(tree, viewId)) || tree;
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const inView = levels ?? (compact ? 1 : 2);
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
  const rgbCss = ([r, g, b]: Rgb) =>
    `rgb(${Math.round(r * 255)} ${Math.round(g * 255)} ${Math.round(b * 255)})`;
  const cssOf = (node: TreeNode) => rgbCss(tintOf(node));

  /* ——— Layout ——— */
  const cache = useRef(new Map<string, PackCircle[]>());
  useEffect(() => cache.current.clear(), [tree, inView]);
  // The frames' layouts (a drill's before and after) come from the cache; the one the render
  // draws is memoized on its own, so render reads no ref.
  const layoutOf = (node: TreeNode, w: number, h: number) => {
    const key = `${node.id}|${Math.round(w)}|${Math.round(h)}`;
    let hit = cache.current.get(key);
    if (!hit) {
      hit = packFor(node, w, h, inView, compact);
      if (cache.current.size > 24) cache.current.clear();
      cache.current.set(key, hit);
    }
    return hit;
  };
  const circles = useMemo(
    () => (status ? [] : packFor(view, width, plotHeight, inView, compact)),
    [status, view, width, plotHeight, inView, compact],
  );
  const indexOf = new Map(circles.map((c, i) => [c.id, i]));
  const leaves = circles.filter((c) => c.leaf);

  const style = resolveStyle({
    geometry: "layout",
    marks: ["point"],
    measure: "amount",
    markCount: circles.length,
    smallestMark: leaves.length ? Math.min(...leaves.map((c) => c.r * 2)) : undefined,
    density,
    material,
  });
  const glass = style.materials.point === "glass";
  const [webgl, setWebgl] = useState(true);
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    for (const warning of style.warnings) console.warn(`[CirclePack] ${warning.message}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [style.warnings.map((w) => w.rule).join()]);

  /* ——— Drilling: beads spring into the group opened ——— */
  const transition = useRef<Transition | null>(null);
  const emitted = useRef(new Set<string>());
  const pendingFocus = useRef<string | null>(null);
  function drillTo(target: TreeNode, focusAfter?: TreeNode) {
    if (target === view || (!target.children.length && target !== tree)) return;
    transition.current = { at: clock(), from: view, to: target };
    pendingFocus.current = focusAfter?.id ?? null;
    if (viewProp === undefined) setLocalView(target === tree ? null : target.id);
    onViewChange?.(target === tree ? null : target.id);
    setActive(null);
  }
  /** What opening a circle shows: a group itself, or a part's group. */
  const drillTarget = (circle: PackCircle): TreeNode | null =>
    !circle.leaf
      ? circle.node
      : circle.drillable
        ? circle.node
        : circle.level === 2 && circle.node.parent
          ? circle.node.parent
          : null;
  useEffect(() => {
    const id = pendingFocus.current;
    if (!id) return;
    pendingFocus.current = null;
    const index = circles.findIndex((c) => c.id === id);
    if (index >= 0) setActive(index);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  const focus = active !== null ? (circles[active] ?? null) : null;
  const litOf = (c: PackCircle) => {
    if (!focus) return 1;
    if (c.id === focus.id || within(c.node, focus.node)) return 1;
    if (within(focus.node, c.node)) return 0.7;
    return 0;
  };

  function layoutDots(w: number, h: number): DotMark[] {
    if (status) return [];
    const now = layoutOf(view, w, h);
    const t = transition.current;
    const age = t ? (clock() - t.at) / 1000 : Infinity;
    const marks: DotMark[] = [];
    let before: PackCircle[] | null = null;
    let zoom:
      | ((c: { x: number; y: number; r: number }) => { x: number; y: number; r: number })
      | null = null;
    if (t && age < 1.2) {
      before = layoutOf(t.from, w, h);
      // The zoom that takes the group opened (in the old view) to fill the plot, or the group we
      // came from (in the new view) to where it filled it.
      const inward = within(t.to, t.from);
      const focusCircle = inward
        ? before.find((c) => c.node === t.to || within(t.to, c.node))
        : now.find((c) => c.node === t.from || within(t.from, c.node));
      if (focusCircle) zoom = packZoom(focusCircle, w, h, 6);
      if (inward && zoom && age < 0.9)
        for (const c of before)
          if (!now.some((n) => n.id === c.id) && !within(c.node, t.to)) {
            const z = zoom(c);
            marks.push({
              key: c.id,
              ...z,
              tint: tintOf(c.node),
              lit: 1,
              level: c.leaf ? 1 : 0,
              hidden: !c.leaf,
            });
          }
    }
    now.forEach((c, i) => {
      let at = { x: c.x, y: c.y, r: c.r };
      // A bead new to the canvas starts where it would have been: grown out of the circle that
      // held it, or (coming back out) beyond the edge, and springs from there.
      if (!emitted.current.has(c.id) && before) {
        const holder = before.find((p) => p.leaf && within(c.node, p.node));
        const opened = holder ? now.find((n) => n.node === holder.node) : null;
        if (holder && opened && !opened.leaf) {
          const k = holder.r / Math.max(1, opened.r);
          at = {
            x: holder.x + (c.x - opened.x) * k,
            y: holder.y + (c.y - opened.y) * k,
            r: c.r * k,
          };
        } else if (holder) at = { x: holder.x, y: holder.y, r: holder.r };
        else if (zoom && !within(t!.to, t!.from)) at = zoom(c);
      }
      marks.push({
        key: c.id,
        ...at,
        tint: tintOf(c.node),
        lit: litOf(c),
        // A group is a flat shell that holds its parts: sprung here, drawn in SVG (`onFrame`), as a
        // large empty glass sphere would go muddy.
        level: c.leaf ? 1 : 0,
        hidden: !c.leaf,
        delay: c.leaf ? Math.min(0.5, 0.12 + (i / Math.max(1, now.length)) * 0.4) : 0,
      });
    });
    // What the bead canvas holds now; a key that leaves and returns starts fresh.
    emitted.current = new Set(marks.map((m) => m.key));
    return marks;
  }

  const uid = `cp${useId().replace(/[^a-zA-Z0-9_-]/g, "")}`;
  const labelEls = useRef(new Map<string, HTMLDivElement>());
  const shellPaths = useRef(new Map<string, SVGPathElement>());
  const shellTexts = useRef(new Map<string, SVGTextElement>());
  const tip = useRef<HTMLDivElement>(null);
  /** Lays a group's name along the top of its shell: a short arc just inside the rim, as long as
   * the text needs; hidden when the shell is too small to carry it. */
  function shellName(c: PackCircle, cx: number, cy: number, r: number, ready: boolean) {
    const path = shellPaths.current.get(c.id),
      text = shellTexts.current.get(c.id);
    if (!path || !text) return;
    const words = `${nameOf(config, c.node)}  ${formatValue(c.node.value, format)}`;
    const width = textWidth(words, 12.5);
    const radius = r - 12;
    const fits = radius > 20 && arcTextFits(Math.PI * 0.8, radius, width, { pad: 10 });
    const half = Math.min(Math.PI * 0.45, (width + 28) / (2 * Math.max(radius, 1)));
    path.setAttribute("d", arcTextPath(cx, cy, radius, -half, half, 12.5).d);
    text.dataset.shown = String(fits && ready && (labels !== "none" || focus?.id === c.id));
  }
  const frames = useRef<DotFrame[]>([]);
  const shellLayer = useRef<SVGSVGElement>(null);
  const shellRings = useRef(new Map<string, SVGCircleElement>());
  /** The group shells: a hairline ring in the group's tint over a faint ink wash, one per hidden
   * mark, following its spring (shells leaving in a zoom included). */
  function drawShells(list: DotFrame[]) {
    const layer = shellLayer.current;
    if (!layer) return;
    const seen = new Set<string>();
    for (const f of list) {
      if (!f.hidden) continue;
      seen.add(f.key);
      let ring = shellRings.current.get(f.key);
      if (!ring) {
        ring = document.createElementNS("http://www.w3.org/2000/svg", "circle");
        layer.append(ring);
        shellRings.current.set(f.key, ring);
      }
      ring.setAttribute("cx", String(round(f.cx)));
      ring.setAttribute("cy", String(round(f.cy)));
      ring.setAttribute("r", String(round(Math.max(0, f.radius - 0.5))));
      ring.style.setProperty("--disc", rgbCss(f.tint));
      ring.style.opacity = String(round(f.shown * (0.3 + 0.7 * f.tone)));
    }
    for (const [key, ring] of shellRings.current)
      if (!seen.has(key)) {
        ring.remove();
        shellRings.current.delete(key);
      }
  }
  function onFrame(list: DotFrame[], w: number, h: number) {
    frames.current = list;
    drawShells(list);
    const byKey = new Map(list.map((f) => [f.key, f]));
    const t = transition.current;
    const settling = t ? (clock() - t.at) / 1000 < 0.55 : false;
    for (const c of leaves) {
      const el = labelEls.current.get(c.id);
      const f = byKey.get(c.id);
      if (!el || !f) continue;
      const name = nameOf(config, c.node);
      const nameW = textWidth(name, c.leaf ? 12.5 : 13),
        figW = figureWidth(formatValue(c.node.value, format), c.leaf ? 14 : 12.5);
      const isActive = focus?.id === c.id;
      let fit = "none";
      if (c.leaf) {
        // Inside the bead: the chord at the label's edge must hold the text.
        const room = (r: number, half: number) =>
          2 * Math.sqrt(Math.max(0, r * r - half * half)) - 8;
        if (f.radius >= 17 && room(f.radius, 17) >= Math.max(nameW, figW)) fit = "full";
        else if (f.radius >= 10 && room(f.radius, 8) >= figW) fit = "figure";
      }
      const wanted = labels === "none" ? isActive : labels === "ends" ? isActive : true;
      el.dataset.fit = wanted && !settling && arrived(f) ? fit : "none";
      el.style.transform = `translate(${round(f.cx)}px, ${round(f.cy)}px) translate(-50%, -50%)`;
      el.style.visibility = "visible";
    }
    // Group names curve along the top of their shells, inside the rim, clear of the beads.
    for (const c of circles) {
      if (c.leaf) continue;
      const f = byKey.get(c.id);
      if (f) shellName(c, f.cx, f.cy, f.radius, !settling);
    }
    if (tip.current && focus) {
      const f = byKey.get(focus.id);
      if (f)
        moveTip(
          tip.current,
          placeBeside(
            { width: tip.current.offsetWidth, height: tip.current.offsetHeight },
            focus.leaf
              ? {
                  x: f.cx - f.radius,
                  y: f.cy - f.radius,
                  width: f.radius * 2,
                  height: f.radius * 2,
                }
              : {
                  x: f.cx - f.radius * 0.72,
                  y: f.cy - f.radius,
                  width: f.radius * 1.44,
                  height: 26,
                },
            { x: 4, y: 4, width: w - 8, height: h - 8 },
          ),
        );
    }
  }

  const { box, canvas, available } = useDotMarks({
    theme,
    replay,
    layout: glass && webgl ? layoutDots : () => [],
    onFrame: glass && webgl ? onFrame : undefined,
  });
  // No WebGL2 for the glass: flat from here on (set while rendering, so it lands in this pass).
  if (!available && webgl) setWebgl(false);
  const flat = !glass || !webgl;

  /** The deepest circle under a point. */
  function pick(x: number, y: number): number | null {
    if (status) return null;
    const source =
      frames.current.length && !flat
        ? frames.current.map((f) => ({ id: f.key, x: f.cx, y: f.cy, r: f.radius }))
        : circles.map((c) => ({ id: c.id, x: c.x, y: c.y, r: c.r }));
    const hits = source.filter((c) => indexOf.has(c.id));
    const i = circleAt(hits, x, y);
    return i === null ? null : (indexOf.get(hits[i].id) ?? null);
  }

  /* ——— Words ——— */
  const nameNode = (node: TreeNode) => (node === tree ? rootName : nameOf(config, node));
  const speak = (node: TreeNode) =>
    describe?.(node) ??
    `${nameNode(node)}: ${plainValue(node.value, format)}, ${plainShare(shareOf(node.value, node.parent?.value ?? tree.value))} of ${node.parent ? nameNode(node.parent) : rootName}, ${plainShare(shareOf(node.value, tree.value))} of the total.${node.children.length ? ` ${node.children.length} parts; press Enter to open.` : ""}`;
  const rows: TooltipRow[] = focus
    ? [
        {
          label: words.value,
          color: cssOf(focus.node),
          value: <Figure value={focus.node.value} {...format} className={roles.figureS} />,
        },
        ...(focus.node.parent && focus.node.parent !== tree
          ? [
              {
                label: <span translate={focus.node.parent.translate === false ? "no" : undefined}>{words.of(nameNode(focus.node.parent))}</span>,
                color: cssOf(focus.node.parent),
                muted: true,
                value: (
                  <Figure
                    value={shareOf(focus.node.value, focus.node.parent.value)}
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
              value={shareOf(focus.node.value, tree.value)}
              kind="percent"
              decimals={1}
              className={`${roles.figureS} ${mutedText}`}
            />
          ),
        },
      ]
    : [];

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
            const index = pick(event.clientX - r.left, event.clientY - r.top);
            if (index === null) {
              // The background zooms back out.
              if (view !== tree) {
                event.stopPropagation();
                drillTo(view.parent ?? tree, view);
              }
              return;
            }
            const target = drillTarget(circles[index]);
            if (!target) return;
            event.stopPropagation();
            drillTo(target);
          }}
          onKeyDownCapture={(event) => {
            if (status || !circles.length) return;
            const arrows: Record<string, "left" | "right" | "up" | "down"> = {
              ArrowLeft: "left",
              ArrowRight: "right",
              ArrowUp: "up",
              ArrowDown: "down",
            };
            const direction = arrows[event.key];
            if (direction) {
              event.preventDefault();
              event.stopPropagation();
              if (active === null) {
                setActive(0);
                return;
              }
              // Spatial among circles at the same level, from where the beads are now.
              const now = circles.map((c) => {
                const f = frames.current.find((frame) => frame.key === c.id);
                return f ? { x: f.cx, y: f.cy, r: f.radius, level: c.level } : c;
              });
              const next = neighbourCircle(now, active, direction);
              // At the edge of a level, step between levels: into a group's parts, or back out.
              if (
                next === active &&
                (direction === "down" || direction === "right") &&
                !circles[active].leaf
              ) {
                const child = circles.findIndex((c) => c.node.parent === circles[active].node);
                setActive(child >= 0 ? child : active);
              } else setActive(next);
            } else if ((event.key === "Enter" || event.key === " ") && focus) {
              const target = drillTarget(focus);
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
            count={status ? 0 : circles.length}
            active={status ? null : active}
            onActiveChange={setActive}
            plotRef={box}
            pick={(x, y) => pick(x, y)}
            label={label}
            help={
              status
                ? undefined
                : "Arrow keys move between neighbouring circles. Click a group, or press Enter, to zoom in; Escape or a click on the background zooms out."
            }
            describe={(index) => (circles[index] ? speak(circles[index].node) : "")}
            table={{
              caption: `${label}: ${nameNode(view)}`,
              columns: [words.part, words.value, words.ofParent, words.ofTotal],
              rows: circles.map((c) => [
                c.level > 1 && c.node.parent
                  ? `${nameNode(c.node.parent)} · ${nameNode(c.node)}`
                  : nameNode(c.node),
                plainValue(c.node.value, format),
                plainShare(shareOf(c.node.value, c.node.parent?.value ?? tree.value)),
                plainShare(shareOf(c.node.value, tree.value)),
              ]),
            }}
          >
            {!flat && !status && (
              <svg
                ref={shellLayer}
                className={`${styles.layer} ${styles.shells}`}
                aria-hidden="true"
              />
            )}
            <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
            {flat && !status && (
              <svg className={styles.layer} aria-hidden="true">
                {circles.map((c) => (
                  <circle
                    key={c.id}
                    className={styles.flatDisc}
                    data-leaf={c.leaf}
                    cx={c.x}
                    cy={c.y}
                    r={c.r}
                    style={
                      { "--disc": cssOf(c.node), opacity: litOf(c) ? 1 : 0.35 } as CSSProperties
                    }
                  />
                ))}
              </svg>
            )}
            {status === "loading" && <ChartState kind="loading" skeleton={BLOCK_SKELETON.pack} />}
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
            {!status && (
              <svg className={`${styles.layer} ${styles.shellNames}`} aria-hidden="true">
                <defs>
                  {circles
                    .filter((c) => !c.leaf)
                    .map((c) => (
                      <path
                        key={c.id}
                        id={`${uid}-${c.id}`}
                        ref={(el) => {
                          if (el) shellPaths.current.set(c.id, el);
                          else shellPaths.current.delete(c.id);
                        }}
                        d={flat ? arcTextPath(c.x, c.y, c.r - 12, -1, 1, 12.5).d : undefined}
                      />
                    ))}
                </defs>
                {circles
                  .filter((c) => !c.leaf)
                  .map((c) => (
                    <text
                      key={c.id}
                      ref={(el) => {
                        if (el) shellTexts.current.set(c.id, el);
                        else shellTexts.current.delete(c.id);
                      }}
                      className={roles.caption}
                      data-shown={flat ? "true" : "false"}
                      data-dim={focus !== null && !litOf(c)}
                    >
                      <textPath href={`#${uid}-${c.id}`} startOffset="50%" textAnchor="middle">
                        <tspan {...{ translate: c.node.translate === false ? "no" : undefined }} className={styles.shellName}>{nameNode(c.node)}</tspan>
                        <tspan className={styles.shellValue} dx="6">
                          {formatValue(c.node.value, format)}
                        </tspan>
                      </textPath>
                    </text>
                  ))}
              </svg>
            )}
            {!status &&
              leaves.map((c) => (
                <div
                  key={c.id}
                  ref={(el) => {
                    if (el) labelEls.current.set(c.id, el);
                    else labelEls.current.delete(c.id);
                  }}
                  className={styles.beadLabel}
                  style={
                    flat
                      ? ({
                          transform: `translate(${round(c.x)}px, ${round(c.y)}px) translate(-50%, -50%)`,
                          visibility: "visible",
                        } as CSSProperties)
                      : undefined
                  }
                  data-fit={
                    flat ? flatFit(c, nameNode(c.node), formatValue(c.node.value, format)) : "none"
                  }
                  data-dim={focus !== null && !litOf(c)}
                  data-active={focus?.id === c.id}
                  aria-hidden="true"
                >
                  <span translate={c.node.translate === false ? "no" : undefined} className={`${styles.beadName} ${roles.caption}`}>{nameNode(c.node)}</span>
                  <Figure
                    value={c.node.value}
                    {...format}
                    className={`${styles.beadValue} ${roles.figureS}`}
                  />
                </div>
              ))}
            {!status && tooltip && focus && (
              <ChartTooltip
                ref={tip}
                title={
                  focus.level > 1 && focus.node.parent ? (
                    <>
                      <span translate={focus.node.parent.translate === false ? "no" : undefined}>{nameNode(focus.node.parent)}</span> ·{" "}
                      <span translate={focus.node.translate === false ? "no" : undefined} className={styles.tipStrong}>{nameNode(focus.node)}</span>
                    </>
                  ) : (
                    <span translate={focus.node.translate === false ? "no" : undefined}>{nameNode(focus.node)}</span>
                  )
                }
                rows={rows}
                footer={partsFoot(focus.node)}
              />
            )}
          </ChartFrame>
        </div>
      </div>
    </ChartScope>
  );
}

const round = (v: number) => Math.round(v * 100) / 100;
/** What of a label fits in a flat disc (no frames to read). */
function flatFit(c: PackCircle, name: string, value: string) {
  const nameW = textWidth(name, c.leaf ? 12.5 : 13),
    figW = figureWidth(value, c.leaf ? 14 : 12.5);
  const room = (half: number) => 2 * Math.sqrt(Math.max(0, c.r * c.r - half * half)) - 8;
  if (c.r >= 17 && room(17) >= Math.max(nameW, figW)) return "full";
  if (c.r >= 10 && room(8) >= figW) return "figure";
  return "none";
}
