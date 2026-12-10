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
/**
 * Treemap layout: squarified tiles for the part of a tree in view, top-level groups with a header
 * band, labels that go inside a tile only when they fit, arrow-key neighbours between tiles, and
 * the zoom that carries tiles between levels. Pure functions over `TreeNode`s.
 */

import { hierarchy, treemap, treemapSquarify, type HierarchyRectangularNode } from "d3-hierarchy";
import type { TreeNode } from "./tree";

export type Box = { x: number; y: number; width: number; height: number };

export type TreemapTile = {
  id: string;
  node: TreeNode;
  box: Box;
  /** Levels below the view's root: 1 for a top-level part, 2 for a part inside a group. */
  level: number;
  /** The top-level part it belongs to in this view (itself at level 1). */
  group: TreeNode;
  /** It has parts of its own that this view doesn't show: a click or Enter opens them. */
  drillable: boolean;
};

export type TreemapGroup = {
  id: string;
  node: TreeNode;
  /** The group's whole region, header included. */
  box: Box;
  /** The band its name sits in, or null when the group is too small for one. */
  header: Box | null;
  /** The container below the header that holds the group's parts (inset by `inset`). */
  tank: Box;
};

export type TreemapOptions = {
  width: number;
  height: number;
  /** 1: top-level parts only. 2: groups with headers and their parts as tiles. */
  levels?: 1 | 2;
  /** Px between tiles inside a group, and between groups. */
  gap?: number;
  groupGap?: number;
  /** Height of a group's header band, px. */
  header?: number;
  /** Px between a group's container wall and the parts inside it. */
  inset?: number;
};

type Datum = { node: TreeNode; kids?: Datum[] };

/**
 * Lays out `view`'s parts in a `width` × `height` box with squarified tiles (as close to square as
 * the values allow), rounded to whole px. With two levels, each top-level part that has children
 * becomes a group: a header band (when the group is big enough to carry one) above a container
 * (`tank`) whose parts sit `inset` px inside its walls.
 * Parts with no value get no tile. Tiles come group by group, largest first.
 */
export function treemapLayout(
  view: TreeNode,
  { width, height, levels = 2, gap = 3, groupGap = 6, header = 24, inset = 0 }: TreemapOptions,
): { tiles: TreemapTile[]; groups: TreemapGroup[] } {
  const tiles: TreemapTile[] = [];
  const groups: TreemapGroup[] = [];
  if (!(width > 0) || !(height > 0) || view.value <= 0 || !view.children.length)
    return { tiles, groups };
  const wrap = (node: TreeNode, level: number): Datum => ({
    node,
    kids:
      level < levels && node.children.length
        ? node.children.filter((c) => c.value > 0).map((c) => wrap(c, level + 1))
        : undefined,
  });
  const root = hierarchy<Datum>(wrap(view, 0), (d) => d.kids)
    .sum((d) => (d.kids?.length ? 0 : d.node.value))
    .sort(() => 0);
  const group = (node: HierarchyRectangularNode<Datum>) =>
    node.depth === 1 && !!node.children?.length;
  const headed = (node: HierarchyRectangularNode<Datum>) =>
    group(node) && node.y1 - node.y0 >= header * 2.2 && node.x1 - node.x0 >= 72;
  const wall = (node: HierarchyRectangularNode<Datum>) => (group(node) ? inset : 0);
  const laid = treemap<Datum>()
    .tile(treemapSquarify.ratio(1))
    .size([width, height])
    .round(true)
    .paddingInner((node) => (node.depth === 0 ? groupGap : gap))
    .paddingTop((node) => (headed(node) ? header : 0) + wall(node))
    .paddingLeft(wall)
    .paddingRight(wall)
    .paddingBottom(wall)(root);

  const boxOf = (node: HierarchyRectangularNode<Datum>): Box => ({
    x: node.x0,
    y: node.y0,
    width: Math.max(0, node.x1 - node.x0),
    height: Math.max(0, node.y1 - node.y0),
  });
  for (const top of laid.children ?? []) {
    if (top.children?.length) {
      const box = boxOf(top);
      const band = headed(top) ? header : 0;
      groups.push({
        id: top.data.node.id,
        node: top.data.node,
        box,
        header: band ? { x: box.x, y: box.y, width: box.width, height: header } : null,
        tank: {
          x: box.x,
          y: box.y + band,
          width: box.width,
          height: Math.max(0, box.height - band),
        },
      });
      for (const leaf of top.children) {
        const b = boxOf(leaf);
        if (b.width < 1 || b.height < 1) continue;
        tiles.push({
          id: leaf.data.node.id,
          node: leaf.data.node,
          box: b,
          level: 2,
          group: top.data.node,
          drillable: leaf.data.node.children.some((c) => c.value > 0),
        });
      }
    } else {
      const b = boxOf(top);
      if (b.width < 1 || b.height < 1) continue;
      tiles.push({
        id: top.data.node.id,
        node: top.data.node,
        box: b,
        level: 1,
        group: top.data.node,
        drillable: top.data.node.children.some((c) => c.value > 0),
      });
    }
  }
  return { tiles, groups };
}

export type TileLabelFit = "full" | "inline" | "figure" | "none";

/**
 * What of a label fits inside a tile: the name over the figure ("full"), both on one line
 * ("inline"), the figure alone, or nothing. Sizes are the measured (or estimated) text widths and
 * line heights; `pad` is the inset from the tile's edges.
 */
export function tileLabelFit(
  box: Pick<Box, "width" | "height">,
  text: { name: number; figure: number; nameLine: number; figureLine: number },
  pad = 8,
): TileLabelFit {
  const room = box.width - pad * 2;
  const tall = box.height - pad * 2;
  if (room <= 0 || tall <= 0) return "none";
  if (tall >= text.nameLine + text.figureLine && room >= Math.max(text.name, text.figure))
    return "full";
  const line = Math.max(text.nameLine, text.figureLine);
  if (tall >= line && room >= text.name + 6 + text.figure) return "inline";
  if (tall >= text.figureLine && room >= text.figure) return "figure";
  return "none";
}

export type Direction = "left" | "right" | "up" | "down";

/**
 * The tile an arrow key moves to from tile `from`: the nearest tile beyond its edge in that
 * direction, preferring tiles that overlap it across the move (so Right goes to the tile beside
 * it, not one diagonally away). Returns `from` when nothing lies that way.
 */
export function neighbourTile(boxes: readonly Box[], from: number, direction: Direction): number {
  const a = boxes[from];
  if (!a) return from;
  const ax = a.x + a.width / 2,
    ay = a.y + a.height / 2;
  let best = from,
    score = Infinity;
  boxes.forEach((b, i) => {
    if (i === from) return;
    let along: number, overlap: number, offset: number;
    if (direction === "right" || direction === "left") {
      along = direction === "right" ? b.x - (a.x + a.width) : a.x - (b.x + b.width);
      overlap = Math.min(a.y + a.height, b.y + b.height) - Math.max(a.y, b.y);
      offset = Math.abs(b.y + b.height / 2 - ay);
    } else {
      along = direction === "down" ? b.y - (a.y + a.height) : a.y - (b.y + b.height);
      overlap = Math.min(a.x + a.width, b.x + b.width) - Math.max(a.x, b.x);
      offset = Math.abs(b.x + b.width / 2 - ax);
    }
    if (along < -1.5) return;
    // Tiles that share an edge span with this one win; then the nearest, then the most aligned.
    const value = (overlap > 0 ? 0 : 10000 - overlap * 4) + Math.max(0, along) * 10 + offset;
    if (value < score) {
      score = value;
      best = i;
    }
  });
  return best;
}

/** `box` carried by the zoom that maps `region` onto `target`: drilling into a group sends its
 * tiles out to fill the plot and everything else beyond its edges. */
export function zoomBox(box: Box, region: Box, target: Box): Box {
  const kx = region.width > 0 ? target.width / region.width : 1,
    ky = region.height > 0 ? target.height / region.height : 1;
  return {
    x: target.x + (box.x - region.x) * kx,
    y: target.y + (box.y - region.y) * ky,
    width: box.width * kx,
    height: box.height * ky,
  };
}

/** The tile under a point, by index, or null. */
export function tileAt(boxes: readonly Box[], x: number, y: number, slack = 0): number | null {
  for (let i = 0; i < boxes.length; i++) {
    const b = boxes[i];
    if (
      x >= b.x - slack &&
      x <= b.x + b.width + slack &&
      y >= b.y - slack &&
      y <= b.y + b.height + slack
    )
      return i;
  }
  return null;
}

/** The smallest box holding all of `boxes`, or null for none. */
export function unionBox(boxes: readonly Box[]): Box | null {
  if (!boxes.length) return null;
  let x0 = Infinity,
    y0 = Infinity,
    x1 = -Infinity,
    y1 = -Infinity;
  for (const b of boxes) {
    x0 = Math.min(x0, b.x);
    y0 = Math.min(y0, b.y);
    x1 = Math.max(x1, b.x + b.width);
    y1 = Math.max(y1, b.y + b.height);
  }
  return { x: x0, y: y0, width: x1 - x0, height: y1 - y0 };
}
