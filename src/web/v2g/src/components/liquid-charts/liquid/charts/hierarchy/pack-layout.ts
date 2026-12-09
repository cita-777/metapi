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
 * Circle pack layout: each part a circle whose area is its value, nested inside its parent's,
 * for the part of a tree in view; the zoom that fills the plot with a group; and the circle under
 * a point. Pure functions over `TreeNode`s.
 */

import { hierarchy, pack } from "d3-hierarchy";
import type { TreeNode } from "./tree";

export type PackCircle = {
  id: string;
  node: TreeNode;
  x: number;
  y: number;
  r: number;
  /** Levels below the view's root: 1 for a top-level part. */
  level: number;
  /** No circles inside it in this view (a leaf, or a part shown closed). */
  leaf: boolean;
  /** It has parts this view doesn't show. */
  drillable: boolean;
};

type Datum = { node: TreeNode; kids?: Datum[] };

/**
 * Packs `view`'s parts into a `width` × `height` box: circle areas proportional to value, groups
 * enclosing their parts with `padding` px between, down to `levels` levels. The top-level circles
 * are centred and scaled to fill the box as far as their extent allows. Parents come before their children; parts with no value
 * are left out.
 */
export function packLayout(
  view: TreeNode,
  {
    width,
    height,
    levels = 2,
    padding = 4,
    rim,
  }: {
    width: number;
    height: number;
    levels?: number;
    padding?: number;
    /** Px kept clear inside each top-level group's rim (for its name); defaults to `padding`. */
    rim?: number;
  },
): PackCircle[] {
  if (!(width > 0) || !(height > 0) || view.value <= 0 || !view.children.length) return [];
  const wrap = (node: TreeNode, level: number): Datum => ({
    node,
    kids:
      level < levels && node.children.length
        ? node.children.filter((c) => c.value > 0).map((c) => wrap(c, level + 1))
        : undefined,
  });
  const root = hierarchy<Datum>(wrap(view, 0), (d) => d.kids).sum((d) =>
    d.kids?.length ? 0 : d.node.value,
  );
  const side = Math.min(width, height);
  const laid = pack<Datum>()
    .size([side, side])
    .padding((node) =>
      node.depth === 0 ? padding * 1.6 : node.depth === 1 ? (rim ?? padding) : padding,
    )(root);
  // The enclosing circle is rarely full: scale the top-level circles' extent up to fill the box.
  const top = laid.children ?? [];
  let x0 = Infinity,
    y0 = Infinity,
    x1 = -Infinity,
    y1 = -Infinity;
  for (const c of top) {
    x0 = Math.min(x0, c.x - c.r);
    y0 = Math.min(y0, c.y - c.r);
    x1 = Math.max(x1, c.x + c.r);
    y1 = Math.max(y1, c.y + c.r);
  }
  const k = top.length && x1 > x0 && y1 > y0 ? Math.min(width / (x1 - x0), height / (y1 - y0)) : 1;
  const ox = top.length ? (width - (x1 - x0) * k) / 2 - x0 * k : (width - side) / 2,
    oy = top.length ? (height - (y1 - y0) * k) / 2 - y0 * k : (height - side) / 2;
  const out: PackCircle[] = [];
  laid.each((node) => {
    if (node.depth === 0 || node.r <= 0) return;
    out.push({
      id: node.data.node.id,
      node: node.data.node,
      x: node.x * k + ox,
      y: node.y * k + oy,
      r: node.r * k,
      level: node.depth,
      leaf: !node.children?.length,
      drillable: !node.children?.length && node.data.node.children.some((c) => c.value > 0),
    });
  });
  return out;
}

/** The deepest circle under a point (by index), or null. Children are drawn over their parents,
 * so the smallest containing circle wins. */
export function circleAt(
  circles: readonly { x: number; y: number; r: number }[],
  x: number,
  y: number,
  slack = 0,
): number | null {
  let best: number | null = null,
    smallest = Infinity;
  circles.forEach((c, i) => {
    if (Math.hypot(x - c.x, y - c.y) <= c.r + slack && c.r < smallest) {
      smallest = c.r;
      best = i;
    }
  });
  return best;
}

/** The zoom that brings circle `focus` to fill a `width` × `height` plot with `margin` px to
 * spare: returns a function carrying any circle with it. */
export function packZoom(
  focus: { x: number; y: number; r: number },
  width: number,
  height: number,
  margin = 8,
) {
  const k = focus.r > 0 ? Math.max(0, Math.min(width, height) / 2 - margin) / focus.r : 1;
  return (c: { x: number; y: number; r: number }) => ({
    x: width / 2 + (c.x - focus.x) * k,
    y: height / 2 + (c.y - focus.y) * k,
    r: c.r * k,
  });
}

/**
 * Where an arrow key moves from circle `from`: the nearest circle at the same level whose centre
 * lies that way (within 60° of the direction), so arrows walk among siblings and neighbouring
 * groups alike. Returns `from` when nothing lies that way.
 */
export function neighbourCircle(
  circles: readonly Pick<PackCircle, "x" | "y" | "r" | "level">[],
  from: number,
  direction: "left" | "right" | "up" | "down",
): number {
  const a = circles[from];
  if (!a) return from;
  const [ux, uy] = { left: [-1, 0], right: [1, 0], up: [0, -1], down: [0, 1] }[direction];
  let best = from,
    score = Infinity;
  circles.forEach((c, i) => {
    if (i === from || c.level !== a.level) return;
    const dx = c.x - a.x,
      dy = c.y - a.y;
    const along = dx * ux + dy * uy;
    const across = Math.abs(dx * uy - dy * ux);
    if (along <= 0 || across > along * Math.tan(Math.PI / 3)) return;
    const value = along + across * 2;
    if (value < score) {
      score = value;
      best = i;
    }
  });
  return best;
}
