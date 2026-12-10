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

import {
  ChartFrame,
  ChartScope,
  ChartState,
  ChartTooltip,
  cssToRgb,
  Figure,
  figureWidth,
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
  Chevron,
  familyColour,
  nameOf,
  partsFoot,
  plainShare,
  plainValue,
  useWidth,
  BLOCK_SKELETON,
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
  bandPath,
  useLiquidBands,
  type LiquidBand,
  type LiquidBandFrame,
} from "@/components/liquid-charts/liquid/bands";
import { strataLayout, strataStep, type StrataCell, type StrataDirection } from "./strata-layout";
import { useEffect, useMemo, useRef, useState, type CSSProperties, type ReactNode } from "react";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { tileLabelFit, type Box } from "./treemap-layout";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { moveTip, placeBeside } from "./place";
import "./hierarchy.css";

/** The clock, for drills, effects and frames: never read while rendering. */
const clock = () => performance.now();

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-hierarchy-");

export type StrataProps = {
  data: HierarchyDatum | readonly HierarchyDatum[];
  /** Colours for the top-level parts, by key; their parts are tints of them. */
  config: ChartConfig;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** Rows (or columns) below the part in view: 2 (the default) or 3. */
  levels?: 2 | 3;
  /** Rows running down (the default), or columns running right. */
  direction?: StrataDirection;
  rootName?: string;
  sort?: "value" | "none";
  /** The part in view (drilled into), by id; null for the whole. Controlled when passed. */
  view?: string | null;
  onViewChange?: (id: string | null) => void;
  /** The cell in focus, by index: row by row, in order along the row. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** `auto`/`all` label every cell its label fits in; `ends` only the first row; `none` none. */
  labels?: LabelMode;
  tooltip?: boolean;
  format?: HierarchyFormat;
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  describe?: (node: TreeNode) => string;
  className?: string;
};

const HEADER = 28;
const GAP = 4;
const PAD = 8;
const FALLBACK: Rgb = [0.56, 0.49, 1];
type Transition = { at: number; from: TreeNode; to: TreeNode };
const pool = (key: string, b: Box) => ({
  key,
  x0: b.x,
  x1: b.x + b.width,
  top: [b.y, b.y] as const,
  bottom: [b.y + b.height, b.y + b.height] as const,
});
const boxOf = (b: Pick<LiquidBand, "x0" | "x1" | "top" | "bottom">): Box => ({
  x: b.x0,
  y: b.top[0],
  width: b.x1 - b.x0,
  height: b.bottom[0] - b.top[0],
});

/**
 * Strata: a liquid icicle. The part in view is header text; below it, one row per level, each part
 * a pool of liquid as wide as its share of its parent and set under it, in tints of its top-level
 * part's colour. Names and shares sit inside the cells they fit. Hover lights a cell's ancestors and
 * descendants (the rest goes graphite); click a cell (or press Enter) to make it the whole width,
 * its parts springing out under it; the header's trail or Escape goes back. Left and Right move
 * along a row, Up and Down between rows. `direction="right"` turns it into columns, and the keys
 * turn with it (Up and Down along a column, Left and Right between columns). Without WebGL the same
 * cells draw flat.
 */
export function Strata({
  data,
  config,
  theme: themeProp,
  height,
  density = "standard",
  levels = 2,
  direction = "down",
  rootName = "Total",
  sort = "value",
  view: viewProp,
  onViewChange,
  active: activeProp,
  onActiveChange,
  labels = "auto",
  tooltip = true,
  format = { kind: "number" },
  material = "glass",
  loading = false,
  empty = false,
  error = false,
  replay = 0,
  label,
  describe,
  className,
}: StrataProps) {
  const theme = usePageTheme(themeProp);
  const compact = density === "tile";
  const plotHeight = height ?? (compact ? 140 : density === "hero" ? 320 : 240);
  const tree = useMemo(() => buildTree(data, { rootName, sort }), [data, rootName, sort]);
  const [localView, setLocalView] = useState<string | null>(null);
  const viewId = viewProp !== undefined ? viewProp : localView;
  const view = (viewId && findNode(tree, viewId)) || tree;
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const [, nudge] = useState(0);
  const nothing = empty || (!loading && !error && tree.value <= 0);
  const status = loading ? "loading" : error ? "error" : nothing ? "empty" : null;
  const header = compact ? 0 : HEADER;
  const flat = material === "flat";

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

  /* ——— Layout ——— */
  const layoutOf = (node: TreeNode, w: number, h: number) =>
    strataLayout(node, { width: w, height: h, levels, gap: GAP, header, direction });
  const laid = status
    ? { cells: [] as StrataCell[], header: null }
    : layoutOf(view, width, plotHeight);
  const cells = laid.cells;

  /* ——— Drilling ——— */
  const transition = useRef<Transition | null>(null);
  const pendingFocus = useRef<string | null>(null);
  function drillTo(target: TreeNode, focusAfter?: TreeNode) {
    if (target === view || (!target.children.some((c) => c.value > 0) && target !== tree)) return;
    transition.current = { at: clock(), from: view, to: target };
    pendingFocus.current = focusAfter?.id ?? null;
    if (viewProp === undefined) setLocalView(target === tree ? null : target.id);
    onViewChange?.(target === tree ? null : target.id);
    setActive(null);
    requestAnimationFrame(() => requestAnimationFrame(() => nudge((n) => n + 1)));
  }
  useEffect(() => {
    const id = pendingFocus.current;
    if (!id) return;
    pendingFocus.current = null;
    const index = cells.findIndex((c) => c.id === id);
    if (index >= 0) setActive(index);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view]);

  /** The zoom between the view before and now, as a map from one layout's px to the other's:
   * along the rows it stretches the part opened to the full width; across them every row moves
   * by the levels between the two views. */
  function zoomAt(w: number, h: number) {
    const t = transition.current;
    const age = t ? (clock() - t.at) / 1000 : Infinity;
    if (!t || age > 1.2) return null;
    const down = direction === "down";
    const along = down ? w : h;
    const before = layoutOf(t.from, w, h);
    const now = layoutOf(view, w, h);
    const inward = within(t.to, t.from) && t.to !== t.from;
    // The part that fills the width in the narrower view, as seen in the wider one.
    const focusCell = inward
      ? before.cells.find((c) => c.node === t.to)
      : now.cells.find((c) => c.node === t.from);
    const rows = Math.abs(t.to.depth - t.from.depth);
    const sample = (before.cells[0] ?? now.cells[0])?.box;
    const step = sample ? (down ? sample.height : sample.width) + GAP : 0;
    if (!focusCell) return null;
    const a0 = down ? focusCell.box.x : focusCell.box.y;
    const len = Math.max(1, down ? focusCell.box.width : focusCell.box.height);
    // narrow → wide: wide px from narrow px; wide → narrow: the inverse.
    const toWide = (b: Box): Box => {
      const k = len / along;
      return down
        ? { x: a0 + b.x * k, y: b.y + rows * step, width: b.width * k, height: b.height }
        : { x: b.x + rows * step, y: a0 + b.y * k, width: b.width, height: b.height * k };
    };
    const toNarrow = (b: Box): Box => {
      const k = along / len;
      return down
        ? { x: (b.x - a0) * k, y: b.y - rows * step, width: b.width * k, height: b.height }
        : { x: b.x - rows * step, y: (b.y - a0) * k, width: b.width, height: b.height * k };
    };
    return { t, age, before, now, inward, toWide, toNarrow };
  }

  /* ——— Focus: a cell lights its ancestors and descendants ——— */
  const focusCell = active !== null ? (cells[active] ?? null) : null;
  const litOf = (cell: StrataCell) =>
    !focusCell || within(focusCell.node, cell.node) || within(cell.node, focusCell.node) ? 1 : 0;

  const emitted = useRef(new Set<string>());
  function layoutCells(w: number, h: number): LiquidBand[] {
    if (status) return [];
    const now = layoutOf(view, w, h);
    const zoom = zoomAt(w, h);
    const bands: LiquidBand[] = [];
    if (zoom?.inward && zoom.age < 0.7) {
      // Cells outside the part opened stretch away past the edges.
      const ids = new Set(now.cells.map((c) => c.id));
      for (const c of zoom.before.cells)
        if (!ids.has(c.id) && !within(c.node, zoom.t.to))
          bands.push({
            ...pool(c.id, zoom.toNarrow(c.box)),
            colour: tintOf(c.node),
            radius: 5,
            pour: "rise",
          });
    }
    now.cells.forEach((cell, i) => {
      const fresh = !emitted.current.has(cell.id);
      const at =
        fresh && zoom ? (zoom.inward ? zoom.toWide(cell.box) : zoom.toNarrow(cell.box)) : cell.box;
      bands.push({
        ...pool(cell.id, at),
        colour: tintOf(cell.node),
        lit: litOf(cell),
        focus: focusCell?.id === cell.id ? 1 : 0,
        radius: compact ? 4 : 5,
        pour: "rise",
        delay: Math.min(
          0.6,
          0.1 + (cell.level - 1) * 0.18 + (i / Math.max(1, now.cells.length)) * 0.2,
        ),
      });
    });
    emitted.current = new Set(bands.map((b) => b.key));
    return bands;
  }

  const labelEls = useRef(new Map<string, HTMLDivElement>());
  const tip = useRef<HTMLDivElement>(null);
  const frames = useRef<{ key: string; box: Box }[]>([]);
  function place(w: number, h: number) {
    const byKey = new Map(frames.current.map((f) => [f.key, f.box]));
    for (const cell of cells) {
      const el = labelEls.current.get(cell.id);
      const box = byKey.get(cell.id);
      if (!el) continue;
      if (!box) {
        el.dataset.fit = "none";
        continue;
      }
      const share = plainShare(shareOf(cell.node.value, view.value));
      const fit = tileLabelFit(
        box,
        {
          name: textWidth(nameOf(config, cell.node), 13) + 2,
          figure: figureWidth(share, 14) + 2,
          nameLine: 16,
          figureLine: 17,
        },
        PAD,
      );
      const settled =
        Math.abs(box.x - cell.box.x) + Math.abs(box.y - cell.box.y) < 3 &&
        Math.abs(box.width - cell.box.width) + Math.abs(box.height - cell.box.height) < 4;
      const wanted = labels === "none" ? false : labels === "ends" ? cell.level === 1 : true;
      el.dataset.fit = wanted && settled ? fit : "none";
      el.style.transform = `translate(${Math.round((box.x + PAD) * 100) / 100}px, ${Math.round((box.y + PAD - 1) * 100) / 100}px)`;
      el.style.maxWidth = `${Math.max(0, box.width - PAD * 2)}px`;
      el.style.visibility = "visible";
    }
    if (tip.current && focusCell) {
      const box = byKey.get(focusCell.id) ?? focusCell.box;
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
  const {
    available: liquidAvailable,
    box: liquidBox,
    canvas: liquidCanvas,
  } = useLiquidBands({
    theme,
    replay,
    layout: flat ? () => [] : layoutCells,
    onFrame: (list: LiquidBandFrame[], w, h) => {
      // Flat pours nothing: its labels are placed from the layout, and the liquid layer's empty
      // frames must not clear them.
      if (flat) return;
      frames.current = list.map((b) => ({ key: b.key, box: boxOf(b) }));
      place(w, h);
    },
  });
  const liquidOn = liquidAvailable && !flat;
  useEffect(() => {
    if (liquidOn || status) return;
    frames.current = cells.map((c) => ({ key: c.id, box: c.box }));
    place(width, plotHeight);
  });

  function pick(x: number, y: number): number | null {
    if (status) return null;
    const source = liquidOn ? frames.current : cells.map((c) => ({ key: c.id, box: c.box }));
    for (const f of source) {
      const b = f.box;
      if (x >= b.x - GAP / 2 && x <= b.x + b.width + GAP / 2 && y >= b.y && y <= b.y + b.height) {
        const index = cells.findIndex((c) => c.id === f.key);
        if (index >= 0) return index;
      }
    }
    return null;
  }

  /* ——— Words ——— */
  const nameNode = (node: TreeNode) => (node === tree ? rootName : nameOf(config, node));
  const speak = (node: TreeNode) =>
    describe?.(node) ??
    `${nameNode(node)}: ${plainValue(node.value, format)}, ${plainShare(shareOf(node.value, node.parent?.value ?? tree.value))} of ${node.parent ? nameNode(node.parent) : rootName}, ${plainShare(shareOf(node.value, tree.value))} of the total.${node.children.length ? " Press Enter to open it." : ""}`;
  const rows: TooltipRow[] = focusCell
    ? [
        {
          label: "Value",
          color: cssOf(focusCell.node),
          value: <Figure value={focusCell.node.value} {...format} className={roles.figureS} />,
        },
        ...(focusCell.node.parent && focusCell.node.parent !== tree
          ? [
              {
                label: `Of ${nameNode(focusCell.node.parent)}`,
                color: cssOf(focusCell.node.parent),
                muted: true,
                value: (
                  <Figure
                    value={shareOf(focusCell.node.value, focusCell.node.parent.value)}
                    kind="percent"
                    decimals={1}
                    className={`${roles.figureS} ${mutedText}`}
                  />
                ),
              },
            ]
          : []),
        {
          label: "Of total",
          color: "var(--chart-ink-3)",
          muted: true,
          value: (
            <Figure
              value={shareOf(focusCell.node.value, tree.value)}
              kind="percent"
              decimals={1}
              className={`${roles.figureS} ${mutedText}`}
            />
          ),
        },
      ]
    : [];
  const path = pathTo(view);

  return (
    <ChartScope theme={theme} className={className}>
      <div
        ref={wrap}
        className={styles.chart}
        onClickCapture={(event) => {
          if (status) return;
          const plot = (event.target as HTMLElement).closest(
            '[role="group"]',
          ) as HTMLElement | null;
          if (!plot || !plot.contains(event.target as Node)) return;
          if ((event.target as HTMLElement).closest("button")) return;
          const r = plot.getBoundingClientRect();
          const index = pick(event.clientX - r.left, event.clientY - r.top);
          if (index === null) return;
          const node = cells[index].node;
          if (!node.children.some((c) => c.value > 0)) return;
          event.stopPropagation();
          drillTo(node);
        }}
        onKeyDownCapture={(event) => {
          if (status || !cells.length) return;
          const key = event.key;
          if (
            key === "ArrowLeft" ||
            key === "ArrowRight" ||
            key === "ArrowUp" ||
            key === "ArrowDown"
          ) {
            event.preventDefault();
            event.stopPropagation();
            setActive(strataStep(cells, active, key, direction));
          } else if ((key === "Enter" || key === " ") && focusCell?.node.children.length) {
            event.preventDefault();
            event.stopPropagation();
            drillTo(focusCell.node);
          } else if ((key === "Escape" || key === "Backspace") && view !== tree) {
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
          count={status ? 0 : cells.length}
          active={status ? null : active}
          onActiveChange={setActive}
          plotRef={liquidBox}
          pick={(x, y) => pick(x, y)}
          label={label}
          help={
            status
              ? undefined
              : direction === "down"
                ? "Left and Right move along a row, Up and Down between rows. Click a part, or press Enter, to open it; Escape goes back."
                : "Up and Down move along a column, Left and Right between columns. Click a part, or press Enter, to open it; Escape goes back."
          }
          describe={(index) => (cells[index] ? speak(cells[index].node) : "")}
          table={{
            caption: `${label}: ${nameNode(view)}`,
            columns: ["Part", "Value", "Of parent", "Of total"],
            rows: cells.map((c) => [
              c.level > 1 && c.node.parent
                ? `${nameNode(c.node.parent)} · ${nameNode(c.node)}`
                : nameNode(c.node),
              plainValue(c.node.value, format),
              plainShare(shareOf(c.node.value, c.node.parent?.value ?? tree.value)),
              plainShare(shareOf(c.node.value, tree.value)),
            ]),
          }}
        >
          <canvas ref={liquidCanvas} aria-hidden="true" />
          {!liquidOn && !status && (
            <svg className={styles.layer} aria-hidden="true">
              {cells.map((c) => (
                <path
                  key={c.id}
                  className={styles.flatPool}
                  data-lit={litOf(c) > 0}
                  data-focus={focusCell?.id === c.id}
                  d={bandPath({ ...pool(c.id, c.box), colour: [0, 0, 0], radius: 5 })}
                  style={{ "--pool": cssOf(c.node) } as CSSProperties}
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
          {!status && laid.header && (
            <div
              className={`${styles.strataHeader} ${roles.caption}`}
              data-direction={direction}
              style={
                direction === "down" ? { height: laid.header.height } : { width: laid.header.width }
              }
            >
              <span className={styles.strataTrail}>
                {path.map((node, i) =>
                  i === path.length - 1 ? (
                    <span key={node.id} className={`${styles.crumbHere} ${roles.label}`}>
                      {nameNode(node)}
                    </span>
                  ) : (
                    <span key={node.id} className={styles.strataStep}>
                      <button
                        type="button"
                        className={styles.crumb}
                        onClick={() => drillTo(node, view)}
                      >
                        {nameNode(node)}
                      </button>
                      <Chevron />
                    </span>
                  ),
                )}
              </span>
              <Figure
                value={view.value}
                {...format}
                className={`${styles.strataTotal} ${roles.figureS}`}
              />
            </div>
          )}
          {!status &&
            cells.map((cell) => (
              <div
                key={cell.id}
                ref={(el) => {
                  if (el) labelEls.current.set(cell.id, el);
                  else labelEls.current.delete(cell.id);
                }}
                className={styles.poolLabel}
                data-fit="none"
                data-active={focusCell?.id === cell.id}
                data-dim={focusCell !== null && !litOf(cell)}
                aria-hidden="true"
              >
                <span className={`${styles.poolName} ${roles.label}`}>{nameNode(cell.node)}</span>
                <Figure
                  value={shareOf(cell.node.value, view.value)}
                  kind="percent"
                  decimals={1}
                  className={`${styles.poolValue} ${roles.figureS}`}
                />
              </div>
            ))}
          {!status && tooltip && focusCell && (
            <ChartTooltip
              ref={tip}
              title={
                focusCell.level > 1 && focusCell.node.parent ? (
                  <>
                    {nameNode(focusCell.node.parent)} ·{" "}
                    <span className={styles.tipStrong}>{nameNode(focusCell.node)}</span>
                  </>
                ) : (
                  nameNode(focusCell.node)
                )
              }
              rows={rows}
              footer={partsFoot(focusCell.node)}
            />
          )}
        </ChartFrame>
      </div>
    </ChartScope>
  );
}
