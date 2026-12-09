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
 * Strata layout: a liquid icicle. One row per level below the part in view (or one column, running
 * right), each part as wide as its share of its parent, set under it with small gaps between
 * siblings. The part in view is header text above the rows, not a bar. Pure functions.
 */

import type { Box } from "./treemap-layout";
import type { TreeNode } from "./tree";

export type StrataDirection = "down" | "right";

export type StrataCell = {
  id: string;
  node: TreeNode;
  /** 1 for the first row (or column). */
  level: number;
  box: Box;
};

export type StrataLayout = {
  cells: StrataCell[];
  /** Where the header text for the part in view goes (null without a header). */
  header: Box | null;
};

/**
 * Lays out `view`'s parts down `levels` rows (or across `levels` columns) in a `width` × `height`
 * box: a `header` band (px) for the part in view, then the rows, `gap` px apart. Inside its
 * parent's span, each part takes its value's share of what the gaps leave, so siblings are exact
 * shares of their parent. Parts with no value get no cell (and no gap). Cells come row by row, in
 * order along the row.
 */
export function strataLayout(
  view: TreeNode,
  {
    width,
    height,
    levels = 2,
    gap = 4,
    header = 0,
    direction = "down",
  }: {
    width: number;
    height: number;
    levels?: number;
    gap?: number;
    header?: number;
    direction?: StrataDirection;
  },
): StrataLayout {
  const cells: StrataCell[] = [];
  if (!(width > 0) || !(height > 0) || levels < 1 || view.value <= 0)
    return { cells, header: null };
  const down = direction === "down";
  // Along: the axis parts share. Across: the axis levels stack on.
  const along = down ? width : height;
  const across = down ? height : width;
  const lead = header > 0 ? header + gap : 0;
  const band = Math.max(1, (across - lead - gap * (levels - 1)) / levels);
  const rows: StrataCell[][] = Array.from({ length: levels }, () => []);
  const split = (node: TreeNode, from: number, to: number, level: number) => {
    const kids = node.children.filter((c) => c.value > 0);
    if (!kids.length || level > levels) return;
    const room = Math.max(0, to - from - gap * (kids.length - 1));
    let cursor = from;
    for (const child of kids) {
      const size = (room * child.value) / node.value;
      const start = lead + (level - 1) * (band + gap);
      if (size >= 0.5)
        rows[level - 1].push({
          id: child.id,
          node: child,
          level,
          box: down
            ? { x: cursor, y: start, width: size, height: band }
            : { x: start, y: cursor, width: band, height: size },
        });
      split(child, cursor, cursor + size, level + 1);
      cursor += size + gap;
    }
  };
  split(view, 0, along, 1);
  for (const row of rows) cells.push(...row);
  return {
    cells,
    header:
      header > 0
        ? down
          ? { x: 0, y: 0, width, height: header }
          : { x: 0, y: 0, width: header, height }
        : null,
  };
}

/**
 * Where an arrow key moves from cell `active`: along a row (Left and Right; Up and Down when the
 * strata run right) to the neighbouring cell, and across rows outward to the first (largest) part
 * or inward to the parent. With nothing in focus any arrow lands on the first cell; at an edge the
 * focus stays.
 */
export function strataStep(
  cells: readonly StrataCell[],
  active: number | null,
  key: "ArrowLeft" | "ArrowRight" | "ArrowUp" | "ArrowDown",
  direction: StrataDirection = "down",
): number | null {
  if (!cells.length) return null;
  const focus = active === null ? null : cells[active];
  if (!focus) return 0;
  const down = direction === "down";
  const forward = down ? "ArrowRight" : "ArrowDown";
  const back = down ? "ArrowLeft" : "ArrowUp";
  const outward = down ? "ArrowDown" : "ArrowRight";
  if (key === forward || key === back) {
    const row = cells
      .map((c, i) => i)
      .filter((i) => cells[i].level === focus.level)
      .sort((a, b) => (down ? cells[a].box.x - cells[b].box.x : cells[a].box.y - cells[b].box.y));
    const at = row.indexOf(active!);
    const next = row[at + (key === forward ? 1 : -1)];
    return next ?? active;
  }
  if (key === outward) {
    const child = cells.findIndex((c) => c.node.parent === focus.node);
    return child >= 0 ? child : active;
  }
  const parent = cells.findIndex((c) => c.node === focus.node.parent);
  return parent >= 0 ? parent : active;
}
