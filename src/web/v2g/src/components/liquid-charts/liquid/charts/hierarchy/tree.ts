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
 * The hierarchy every chart in this family reads: a tree of named parts whose parents sum their
 * children exactly. Treemap, Sunburst and CirclePack all build one with `buildTree`, then lay out
 * the part of it in view (the drilled root and a level or two below). Pure functions, safe on the
 * server and in tests.
 */

import { mixRgb, type Rgb, type Theme } from "@/components/liquid-charts/liquid/core/colour";

/** One part of a whole. Leaves carry a `value`; a parent's value is always the sum of its
 * children (any value given on a parent is ignored, so the chart never disagrees with itself). */
export type HierarchyDatum = {
  /** The part's key in `config` (top-level parts take their colour from it). Defaults to a slug
   * of the name. */
  key?: string;
  name: string;
  translate?: boolean;
  value?: number;
  /** A second measure (growth, change), shown as height when a circular chart tilts. */
  measure?: number;
  children?: readonly HierarchyDatum[];
};

export type TreeNode = {
  /** Unique in the tree: the keys from the root down, joined by "/". */
  id: string;
  key: string;
  name: string;
  translate?: boolean;
  /** The leaf's value, or the exact sum of the children's. Never negative. */
  value: number;
  measure?: number;
  depth: number;
  parent: TreeNode | null;
  children: TreeNode[];
  /** Index among its siblings in display order, and how many siblings there are. */
  index: number;
  siblings: number;
  /** The key of its top-level ancestor (itself at depth 1): the colour family it belongs to. */
  family: string;
};

const finite = (value: number | undefined) =>
  value !== undefined && Number.isFinite(value) && value > 0 ? value : 0;

/** A key from a name: lower case, words joined by hyphens. */
export const slug = (name: string) =>
  name
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "") || "part";

/**
 * Builds the tree. An array becomes the children of a root called `rootName`. Children are sorted
 * largest first (ties keep their order) unless `sort` is "none". Negative, missing and non-finite
 * leaf values count as zero. Sibling keys that repeat get a numeric suffix so every id is unique.
 */
export function buildTree(
  data: HierarchyDatum | readonly HierarchyDatum[],
  { rootName = "Total", sort = "value" }: { rootName?: string; sort?: "value" | "none" } = {},
): TreeNode {
  const top: HierarchyDatum = Array.isArray(data)
    ? { name: rootName, key: "root", children: data as readonly HierarchyDatum[] }
    : (data as HierarchyDatum);

  function visit(datum: HierarchyDatum, parent: TreeNode | null, key: string): TreeNode {
    const depth = parent ? parent.depth + 1 : 0;
    const node: TreeNode = {
      id: parent ? (parent.depth === 0 ? key : `${parent.id}/${key}`) : key,
      key,
      name: datum.name,
      translate: datum.translate,
      value: 0,
      measure: datum.measure,
      depth,
      parent,
      children: [],
      index: 0,
      siblings: 1,
      family: depth <= 1 ? key : (parent?.family ?? key),
    };
    const kids = datum.children ?? [];
    if (kids.length) {
      const used = new Map<string, number>();
      node.children = kids.map((child) => {
        const base = child.key ?? slug(child.name);
        const seen = used.get(base) ?? 0;
        used.set(base, seen + 1);
        return visit(child, node, seen ? `${base}-${seen + 1}` : base);
      });
      if (sort === "value")
        node.children = node.children
          .map((child, order) => ({ child, order }))
          .sort((a, b) => b.child.value - a.child.value || a.order - b.order)
          .map(({ child }) => child);
      node.children.forEach((child, i) => {
        child.index = i;
        child.siblings = node.children.length;
      });
      node.value = node.children.reduce((sum, child) => sum + child.value, 0);
    } else node.value = finite(datum.value);
    return node;
  }
  return visit(top, null, top.key ?? "root");
}

/** Every node below `root` down to `levels` levels (root excluded), parents before children. */
export function descendants(root: TreeNode, levels = Infinity): TreeNode[] {
  const out: TreeNode[] = [];
  const walk = (node: TreeNode) => {
    for (const child of node.children) {
      if (child.depth - root.depth > levels) continue;
      out.push(child);
      walk(child);
    }
  };
  walk(root);
  return out;
}

/** The node with this id under (or equal to) `root`, or null. */
export function findNode(root: TreeNode, id: string): TreeNode | null {
  if (root.id === id) return root;
  for (const child of root.children) {
    if (id === child.id || id.startsWith(`${child.id}/`)) return findNode(child, id);
  }
  return null;
}

/** The nodes from the tree's root to `node`, both included. */
export function pathTo(node: TreeNode): TreeNode[] {
  const path: TreeNode[] = [];
  for (let at: TreeNode | null = node; at; at = at.parent) path.unshift(at);
  return path;
}

/** True when `node` is `ancestor` or lies below it. */
export const within = (node: TreeNode, ancestor: TreeNode) =>
  node === ancestor || node.id.startsWith(`${ancestor.id}/`) || ancestor.depth === 0;

/** The ancestor of `node` one level below `root` (the group it sits in from root's view), or
 * null when `node` is `root` itself or outside it. */
export function childOn(node: TreeNode, root: TreeNode): TreeNode | null {
  if (node === root || !within(node, root)) return null;
  let at: TreeNode = node;
  while (at.parent && at.parent !== root) at = at.parent;
  return at.parent === root ? at : null;
}

/** How deep the tree goes below `root`. */
export function height(root: TreeNode): number {
  let deepest = 0;
  for (const child of root.children) deepest = Math.max(deepest, 1 + height(child));
  return deepest;
}

/** Share of `whole` (0 when the whole is empty). */
export const shareOf = (value: number, whole: number) => (whole > 0 ? value / whole : 0);

/**
 * A part's tint within its family: the family's colour for a top-level part; below it, siblings
 * step towards a paler (dark cards) or deeper (light cards) version of their parent's tint, the
 * largest staying closest. Always a version of the family's hue, never grey.
 */
export function familyTint(node: TreeNode, base: Rgb, theme: Theme): Rgb {
  if (node.depth <= 1 || !node.parent) return base;
  const parent = familyTint(node.parent, base, theme);
  const step = node.siblings > 1 ? node.index / (node.siblings - 1) : 0;
  // Each step paler, by rank; kept short of washing out, so a label still reads on the palest.
  const towards: Rgb = [1, 1, 1];
  const reach = theme === "dark" ? 0.3 : 0.28;
  const depthEase = 1 / Math.max(1, node.depth - 1);
  return mixRgb(parent, towards, step * reach * depthEase);
}
