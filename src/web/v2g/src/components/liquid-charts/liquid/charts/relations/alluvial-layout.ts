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
 * Alluvial layout: categories stacked in ordered stages (a plan each quarter), each node as tall as
 * what is in it, and the flows between neighbouring stages as bands as wide as what moves. The
 * data is paths (a cohort and the category it sat in at each stage), so a flow can be split by
 * where its paths started or ended, and any node or flow can be traced exactly through every
 * stage. Pure functions.
 */

import { bandEdge } from "@/components/liquid-charts/liquid/bands/liquid-bands";

export type AlluvialPath = {
  /** The category at each stage, in stage order; null where the cohort is not present. */
  path: readonly (string | null)[];
  value: number;
};

export type AlluvialNode = {
  index: number;
  /** `stage:category`. */
  id: string;
  stage: number;
  key: string;
  /** The category's place in the order, top to bottom. */
  order: number;
  value: number;
  /** What arrives from the stage before, and leaves for the stage after. */
  inflow: number;
  outflow: number;
  x0: number;
  x1: number;
  y0: number;
  y1: number;
};

export type AlluvialLink = {
  index: number;
  /** The stage it leaves. */
  stage: number;
  source: number;
  target: number;
  value: number;
  x0: number;
  x1: number;
  /** Its span on the source node's face, and on the target's. */
  sy: readonly [number, number];
  ty: readonly [number, number];
};

export type AlluvialLayout = {
  stages: number;
  categories: string[];
  nodes: AlluvialNode[];
  links: AlluvialLink[];
  /** The cleaned paths (finite, positive, one entry per stage). */
  paths: AlluvialPath[];
  /** Each stage's left edge and its total. */
  stageX: number[];
  totals: number[];
  /** Px per unit. */
  scale: number;
};

export type AlluvialOptions = {
  width: number;
  height: number;
  nodeWidth?: number;
  nodePadding?: number;
  /** Category order, top to bottom; others follow in order of first appearance. */
  categories?: readonly string[];
};

/** The categories in order: the given ones first, then any others as they first appear, stage by
 * stage. */
export function categoryOrder(
  paths: readonly AlluvialPath[],
  stages: number,
  given: readonly string[] = [],
): string[] {
  const order = [...new Set(given)];
  const seen = new Set(order);
  for (let s = 0; s < stages; s++)
    for (const p of paths) {
      const c = p.path[s];
      if (c != null && !seen.has(c)) {
        seen.add(c);
        order.push(c);
      }
    }
  return order;
}

/**
 * Lays out the stages left to right and each stage's nodes top to bottom in one category order,
 * centred, at one scale for every stage (so the same count is the same height everywhere). Links
 * leave a node in the order of their targets and arrive in the order of their sources, so bands
 * cross as little as they can.
 */
export function alluvialLayout(
  pathData: readonly AlluvialPath[],
  stageCount: number,
  { width, height, nodeWidth = 8, nodePadding = 14, categories: given }: AlluvialOptions,
): AlluvialLayout {
  const stages = Math.max(0, Math.floor(stageCount));
  const paths: AlluvialPath[] = pathData
    .filter((p) => Number.isFinite(p.value) && p.value > 0)
    .map((p) => ({
      value: p.value,
      path: Array.from({ length: stages }, (_, s) => p.path[s] ?? null),
    }));
  const categories = categoryOrder(paths, stages, given);
  const rank = new Map(categories.map((c, i) => [c, i]));
  const empty: AlluvialLayout = {
    stages,
    categories,
    nodes: [],
    links: [],
    paths,
    stageX: [],
    totals: [],
    scale: 0,
  };
  if (!stages || !paths.length) return empty;

  // Node values.
  const values: Map<string, number>[] = Array.from({ length: stages }, () => new Map());
  for (const p of paths)
    p.path.forEach((c, s) => {
      if (c != null) values[s].set(c, (values[s].get(c) ?? 0) + p.value);
    });
  const totals = values.map((m) => [...m.values()].reduce((a, b) => a + b, 0));
  const counts = values.map((m) => m.size);
  const w = Math.max(0, width),
    h = Math.max(0, height);
  const nw = Math.min(nodeWidth, w / Math.max(1, stages));
  let scale = Infinity;
  for (let s = 0; s < stages; s++)
    if (totals[s] > 0)
      scale = Math.min(scale, Math.max(0, h - nodePadding * (counts[s] - 1)) / totals[s]);
  if (!Number.isFinite(scale)) scale = 0;
  const stageX = Array.from({ length: stages }, (_, s) =>
    stages > 1 ? (s * (w - nw)) / (stages - 1) : (w - nw) / 2,
  );

  const nodes: AlluvialNode[] = [];
  const at = new Map<string, number>();
  for (let s = 0; s < stages; s++) {
    const keys = [...values[s].keys()].sort((a, b) => rank.get(a)! - rank.get(b)!);
    const used = totals[s] * scale + nodePadding * Math.max(0, keys.length - 1);
    let y = (h - used) / 2;
    for (const key of keys) {
      const value = values[s].get(key)!;
      const id = `${s}:${key}`;
      at.set(id, nodes.length);
      nodes.push({
        index: nodes.length,
        id,
        stage: s,
        key,
        order: rank.get(key)!,
        value,
        inflow: 0,
        outflow: 0,
        x0: stageX[s],
        x1: stageX[s] + nw,
        y0: y,
        y1: y + value * scale,
      });
      y += value * scale + nodePadding;
    }
  }

  // Links between neighbouring stages.
  const linkValue = new Map<string, { stage: number; source: number; target: number; value: number }>();
  for (const p of paths)
    for (let s = 0; s + 1 < stages; s++) {
      const a = p.path[s],
        b = p.path[s + 1];
      if (a == null || b == null) continue;
      const source = at.get(`${s}:${a}`)!;
      const target = at.get(`${s + 1}:${b}`)!;
      const id = `${source}:${target}`;
      linkValue.set(id, { stage: s, source, target, value: (linkValue.get(id)?.value ?? 0) + p.value });
    }
  const links: AlluvialLink[] = [];
  for (const { stage, source, target, value } of linkValue.values()) {
    links.push({
      index: 0,
      stage,
      source,
      target,
      value,
      x0: nodes[source].x1,
      x1: nodes[target].x0,
      sy: [0, 0],
      ty: [0, 0],
    });
  }
  links.sort(
    (l, m) =>
      l.stage - m.stage ||
      nodes[l.source].order - nodes[m.source].order ||
      nodes[l.target].order - nodes[m.target].order,
  );
  links.forEach((l, i) => (l.index = i));
  // Faces: out-links by target order from the node's top, in-links by source order.
  const outTop = nodes.map((n) => n.y0),
    inTop = nodes.map((n) => n.y0);
  for (const l of links) {
    const height = l.value * scale;
    l.sy = [outTop[l.source], outTop[l.source] + height];
    outTop[l.source] += height;
    nodes[l.source].outflow += l.value;
  }
  const byTarget = [...links].sort(
    (l, m) =>
      l.stage - m.stage ||
      nodes[l.target].order - nodes[m.target].order ||
      nodes[l.source].order - nodes[m.source].order,
  );
  for (const l of byTarget) {
    const height = l.value * scale;
    l.ty = [inTop[l.target], inTop[l.target] + height];
    inTop[l.target] += height;
    nodes[l.target].inflow += l.value;
  }
  return { stages, categories, nodes, links, paths, stageX, totals, scale };
}

/** Which category colours a path: where it started, where it ended up, or (for `source`) none, so
 * each flow takes its source node's colour. */
export type AlluvialColourBy = "start" | "outcome" | "source";

export const pathStart = (p: AlluvialPath) => p.path.find((c) => c != null) ?? null;
export const pathOutcome = (p: AlluvialPath) =>
  [...p.path].reverse().find((c) => c != null) ?? null;

export type AlluvialSlice = {
  key: string;
  link: number;
  /** The category whose colour it takes. */
  colour: string;
  value: number;
  /** Traced (lit in a trace), untraced, or null when nothing is traced. */
  traced: boolean | null;
  x0: number;
  x1: number;
  top: readonly [number, number];
  bottom: readonly [number, number];
};

/**
 * The flows as slices: each link split by the category that colours its paths (in category
 * order), and, while something is traced, each of those split again into its traced paths (first)
 * and the rest. A slice keeps its key as long as its colour group exists; the traced part of a
 * group is keyed `…:t`, so a trace grows out of the group instead of replacing it.
 */
export function alluvialSlices(
  layout: Pick<AlluvialLayout, "links" | "nodes" | "paths" | "categories">,
  colourBy: AlluvialColourBy = "start",
  trace?: ((path: number) => boolean) | null,
): AlluvialSlice[] {
  const rank = new Map(layout.categories.map((c, i) => [c, i]));
  const out: AlluvialSlice[] = [];
  for (const l of layout.links) {
    const a = layout.nodes[l.source].key,
      b = layout.nodes[l.target].key;
    const groups = new Map<string, { traced: number; rest: number }>();
    layout.paths.forEach((p, i) => {
      if (p.path[l.stage] !== a || p.path[l.stage + 1] !== b) return;
      const colour =
        colourBy === "source" ? a : colourBy === "start" ? pathStart(p)! : pathOutcome(p)!;
      const g = groups.get(colour) ?? { traced: 0, rest: 0 };
      if (trace?.(i)) g.traced += p.value;
      else g.rest += p.value;
      groups.set(colour, g);
    });
    const ordered = [...groups.entries()].sort((x, y) => rank.get(x[0])! - rank.get(y[0])!);
    let cum = 0;
    const push = (key: string, colour: string, value: number, traced: boolean | null) => {
      if (!(value > 0)) return;
      const f0 = cum / l.value,
        f1 = (cum + value) / l.value;
      cum += value;
      out.push({
        key,
        link: l.index,
        colour,
        value,
        traced,
        x0: l.x0,
        x1: l.x1,
        top: [l.sy[0] + (l.sy[1] - l.sy[0]) * f0, l.ty[0] + (l.ty[1] - l.ty[0]) * f0],
        bottom: [l.sy[0] + (l.sy[1] - l.sy[0]) * f1, l.ty[0] + (l.ty[1] - l.ty[0]) * f1],
      });
    };
    for (const [colour, g] of ordered) {
      const key = JSON.stringify([l.stage, a, b, colour]);
      if (!trace) push(key, colour, g.rest, null);
      else {
        push(`${key}:t`, colour, g.traced, true);
        push(key, colour, g.rest, false);
      }
    }
  }
  return out;
}

/** The paths through a node, or through a link: what a trace lights. */
export function traceOf(
  layout: Pick<AlluvialLayout, "nodes" | "links" | "paths">,
  item: { node?: number; link?: number },
): (path: number) => boolean {
  if (item.node !== undefined) {
    const n = layout.nodes[item.node];
    return (i) => layout.paths[i]?.path[n.stage] === n.key;
  }
  const l = layout.links[item.link ?? -1];
  if (!l) return () => false;
  const a = layout.nodes[l.source].key,
    b = layout.nodes[l.target].key;
  return (i) => layout.paths[i]?.path[l.stage] === a && layout.paths[i]?.path[l.stage + 1] === b;
}

/** How much of each node a trace passes through, by node index. */
export function tracedNodes(
  layout: Pick<AlluvialLayout, "nodes" | "paths">,
  trace: (path: number) => boolean,
): Map<number, number> {
  const at = new Map(layout.nodes.map((n) => [n.id, n.index]));
  const result = new Map<number, number>();
  layout.paths.forEach((p, i) => {
    if (!trace(i)) return;
    p.path.forEach((c, s) => {
      if (c == null) return;
      const index = at.get(`${s}:${c}`);
      if (index !== undefined) result.set(index, (result.get(index) ?? 0) + p.value);
    });
  });
  return result;
}

/** The link under a point (`slack` px either side of its band), or null. */
export function alluvialLinkAt(
  links: readonly AlluvialLink[],
  x: number,
  y: number,
  slack = 1,
): number | null {
  let best: number | null = null,
    thinnest = Infinity;
  for (const l of links) {
    if (x < l.x0 || x > l.x1) continue;
    const top = bandEdge(l, [l.sy[0], l.ty[0]], x),
      bottom = bandEdge(l, [l.sy[1], l.ty[1]], x);
    if (y >= top - slack && y <= bottom + slack && bottom - top < thinnest) {
      thinnest = bottom - top;
      best = l.index;
    }
  }
  return best;
}

/**
 * Arrow keys on an alluvial. Items are the nodes (by stage, top to bottom), then the links. Up and
 * Down move within a stage (wrapping); Left and Right move to the neighbouring stage, to the same
 * category when it is there and otherwise to the nearest node. From a link, Left goes to its
 * source and Right to its target.
 */
export function alluvialStep(
  layout: Pick<AlluvialLayout, "nodes" | "links" | "stages">,
  active: number | null,
  key: string,
): number | null {
  const { nodes, links } = layout;
  if (!nodes.length) return null;
  const n = nodes.length;
  if (active === null) return key === "End" ? n - 1 : 0;
  if (active >= n) {
    const l = links[active - n];
    if (!l) return 0;
    return key === "ArrowRight" ? l.target : l.source;
  }
  const node = nodes[active];
  const inStage = (s: number) => nodes.filter((m) => m.stage === s);
  if (key === "ArrowUp" || key === "ArrowDown") {
    const column = inStage(node.stage);
    const i = column.findIndex((m) => m.index === node.index);
    const step = key === "ArrowDown" ? 1 : -1;
    return column[(i + step + column.length) % column.length].index;
  }
  if (key === "ArrowLeft" || key === "ArrowRight") {
    const step = key === "ArrowRight" ? 1 : -1;
    for (let s = node.stage + step; s >= 0 && s < layout.stages; s += step) {
      const column = inStage(s);
      if (!column.length) continue;
      const same = column.find((m) => m.key === node.key);
      if (same) return same.index;
      const mid = (node.y0 + node.y1) / 2;
      return column.reduce((best, m) =>
        Math.abs((m.y0 + m.y1) / 2 - mid) < Math.abs((best.y0 + best.y1) / 2 - mid) ? m : best,
      ).index;
    }
    return active;
  }
  if (key === "Home") return 0;
  if (key === "End") return n - 1;
  return active;
}
