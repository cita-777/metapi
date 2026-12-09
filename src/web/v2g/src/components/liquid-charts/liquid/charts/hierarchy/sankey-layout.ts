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
 * Sankey layout: nodes in columns, each as tall as the most that passes through it, and links as
 * ribbons as wide as their flow (d3-sankey's layout, with the input cleaned first). Ribbon paths,
 * the link under a point, a point along a link, and the shares a tooltip reads. Pure functions.
 */

import {
  sankey,
  sankeyCenter,
  sankeyJustify,
  sankeyLeft,
  sankeyRight,
  type SankeyNode,
} from "d3-sankey";

export type SankeyNodeDatum = {
  /** The node's key in `config` (its colour and label) and in links. */
  key: string;
  /** A display name when the config has no label. */
  name?: string;
};
export type SankeyLinkDatum = { source: string; target: string; value: number };
export type SankeyAlign = "justify" | "left" | "right" | "center";

export type FlowNode = {
  key: string;
  index: number;
  name: string;
  x0: number;
  x1: number;
  y0: number;
  y1: number;
  /** The most that passes through: the larger of what comes in and what goes out. */
  value: number;
  inflow: number;
  outflow: number;
  column: number;
  /** Indices of the links that end here, and that leave from here. */
  incoming: number[];
  outgoing: number[];
};

export type FlowLink = {
  index: number;
  /** Node indices. */
  source: number;
  target: number;
  value: number;
  /** The ribbon's width, and where its middle meets the source and target nodes. */
  width: number;
  y0: number;
  y1: number;
  x0: number;
  x1: number;
};

export type SankeyResult = {
  nodes: FlowNode[];
  links: FlowLink[];
  columns: number;
  /** Set when the input could not be laid out (a cycle). */
  error?: "circular";
  /** Links dropped because a node was unknown, the value was not positive, or it looped. */
  dropped: number;
};

const ALIGN = {
  justify: sankeyJustify,
  left: sankeyLeft,
  right: sankeyRight,
  center: sankeyCenter,
};

/**
 * Lays out a flow in a `width` × `height` box (node columns from x 0 to `width`). Links to unknown
 * nodes, to themselves, or with a value that is not a positive number are dropped; nodes with no
 * links are left out. A cycle cannot be laid out: the result is empty with `error: "circular"`.
 * Node order is kept within each column (no re-sorting), so the reading order is the data's;
 * links are ordered at each node to keep ribbons from crossing.
 */
export function sankeyLayout(
  nodes: readonly SankeyNodeDatum[],
  links: readonly SankeyLinkDatum[],
  {
    width,
    height,
    nodeWidth = 14,
    nodePadding = 18,
    align = "justify",
    iterations = 32,
  }: {
    width: number;
    height: number;
    nodeWidth?: number;
    nodePadding?: number;
    align?: SankeyAlign;
    iterations?: number;
  },
): SankeyResult {
  const empty: SankeyResult = { nodes: [], links: [], columns: 0, dropped: 0 };
  if (!(width > 0) || !(height > 0)) return empty;
  const known = new Set(nodes.map((n) => n.key));
  const kept = links.filter(
    (l) =>
      known.has(l.source) &&
      known.has(l.target) &&
      l.source !== l.target &&
      Number.isFinite(l.value) &&
      l.value > 0,
  );
  const dropped = links.length - kept.length;
  const used = new Set(kept.flatMap((l) => [l.source, l.target]));
  const keptNodes = nodes.filter(
    (n, i) => used.has(n.key) && nodes.findIndex((m) => m.key === n.key) === i,
  );
  if (!keptNodes.length) return { ...empty, dropped };

  type N = { key: string; name: string };
  type L = { value: number };
  const graph = {
    nodes: keptNodes.map((n) => ({ key: n.key, name: n.name ?? n.key })),
    links: kept.map((l) => ({ source: l.source, target: l.target, value: l.value })),
  };
  const layout = sankey<N, L>()
    .nodeId((n) => n.key)
    .nodeAlign(ALIGN[align])
    .nodeWidth(Math.min(nodeWidth, width / 2))
    .nodePadding(nodePadding)
    .nodeSort(() => 0)
    .iterations(iterations)
    .extent([
      [0, 0],
      [width, height],
    ]);
  let laid;
  try {
    laid = layout(graph);
  } catch {
    return { ...empty, error: "circular", dropped };
  }
  const index = new Map(laid.nodes.map((n, i) => [n, i]));
  let columns = 0;
  // d3-sankey sets `layer` (the aligned column); its types predate it.
  const layerOf = (n: SankeyNode<N, L>) => (n as { layer?: number }).layer ?? n.depth ?? 0;
  const outNodes: FlowNode[] = laid.nodes.map((n, i) => {
    columns = Math.max(columns, layerOf(n) + 1);
    return {
      key: n.key,
      index: i,
      name: n.name,
      x0: n.x0 ?? 0,
      x1: n.x1 ?? 0,
      y0: n.y0 ?? 0,
      y1: n.y1 ?? 0,
      value: n.value ?? 0,
      inflow: 0,
      outflow: 0,
      column: layerOf(n),
      incoming: [],
      outgoing: [],
    };
  });
  const outLinks: FlowLink[] = laid.links.map((l, i) => {
    const s = index.get(l.source as SankeyNode<N, L>) ?? 0,
      t = index.get(l.target as SankeyNode<N, L>) ?? 0;
    outNodes[s].outflow += l.value;
    outNodes[s].outgoing.push(i);
    outNodes[t].inflow += l.value;
    outNodes[t].incoming.push(i);
    return {
      index: i,
      source: s,
      target: t,
      value: l.value,
      width: l.width ?? 0,
      y0: l.y0 ?? 0,
      y1: l.y1 ?? 0,
      x0: outNodes[s].x1,
      x1: outNodes[t].x0,
    };
  });
  return { nodes: outNodes, links: outLinks, columns, dropped };
}

/** A link's ribbon as SVG path data: its top and bottom edges as matching S-curves between the
 * source's right side and the target's left side. `grow` widens it (px each side). */
export function ribbonPath(link: Pick<FlowLink, "x0" | "x1" | "y0" | "y1" | "width">, grow = 0) {
  const h = Math.max(0.5, link.width / 2 + grow);
  const xi = (link.x0 + link.x1) / 2;
  const f = (v: number) => Math.round(v * 100) / 100;
  return (
    `M${f(link.x0)} ${f(link.y0 - h)}C${f(xi)} ${f(link.y0 - h)} ${f(xi)} ${f(link.y1 - h)} ${f(link.x1)} ${f(link.y1 - h)}` +
    `L${f(link.x1)} ${f(link.y1 + h)}C${f(xi)} ${f(link.y1 + h)} ${f(xi)} ${f(link.y0 + h)} ${f(link.x0)} ${f(link.y0 + h)}Z`
  );
}

/** The point at `t` (0 at the source, 1 at the target) along a link's middle. */
export function linkPoint(link: Pick<FlowLink, "x0" | "x1" | "y0" | "y1">, t: number) {
  const u = 1 - t;
  const xi = (link.x0 + link.x1) / 2;
  // A cubic with control points level with each end, half way across.
  const x = u * u * u * link.x0 + 3 * u * u * t * xi + 3 * u * t * t * xi + t * t * t * link.x1;
  const y =
    u * u * u * link.y0 + 3 * u * u * t * link.y0 + 3 * u * t * t * link.y1 + t * t * t * link.y1;
  return { x, y };
}

/** The link under a point (by index), or null. Where ribbons overlap, the narrower one wins, so a
 * thin flow stays reachable over a wide one. */
export function linkAt(
  links: readonly Pick<FlowLink, "x0" | "x1" | "y0" | "y1" | "width">[],
  x: number,
  y: number,
  slack = 1,
): number | null {
  let best: number | null = null,
    narrowest = Infinity;
  links.forEach((link, i) => {
    if (x < link.x0 || x > link.x1 || link.x1 <= link.x0) return;
    // x(t) rises monotonically; find t for x by bisection, then compare y with the middle there.
    let lo = 0,
      hi = 1;
    for (let k = 0; k < 24; k++) {
      const mid = (lo + hi) / 2;
      if (linkPoint(link, mid).x < x) lo = mid;
      else hi = mid;
    }
    const centre = linkPoint(link, (lo + hi) / 2).y;
    if (Math.abs(y - centre) <= link.width / 2 + slack && link.width < narrowest) {
      narrowest = link.width;
      best = i;
    }
  });
  return best;
}

/** What a link's tooltip reads: its share of what leaves its source and of what reaches its
 * target. */
export function linkShares(link: FlowLink, nodes: readonly FlowNode[]) {
  const s = nodes[link.source],
    t = nodes[link.target];
  return {
    ofSource: s && s.outflow > 0 ? link.value / s.outflow : 0,
    ofTarget: t && t.inflow > 0 ? link.value / t.inflow : 0,
  };
}

/** The node's flows in reading order (by column, then top to bottom), then the links (by their
 * source's order, then top to bottom): the order the keyboard steps through. */
export function flowOrder(result: Pick<SankeyResult, "nodes" | "links">): {
  nodes: number[];
  links: number[];
} {
  const nodes = result.nodes
    .map((n) => n.index)
    .sort((a, b) => {
      const p = result.nodes[a],
        q = result.nodes[b];
      return p.column - q.column || p.y0 - q.y0 || a - b;
    });
  const rank = new Map(nodes.map((n, i) => [n, i]));
  const links = result.links
    .map((l) => l.index)
    .sort((a, b) => {
      const p = result.links[a],
        q = result.links[b];
      return (rank.get(p.source) ?? 0) - (rank.get(q.source) ?? 0) || p.y0 - q.y0 || a - b;
    });
  return { nodes, links };
}

export type FlowItem = { node: number; link?: undefined } | { link: number; node?: undefined };

/** The items the keyboard steps through, in `flowOrder`: nodes first, then links. */
export function flowItems(result: Pick<SankeyResult, "nodes" | "links">): FlowItem[] {
  const order = flowOrder(result);
  return [...order.nodes.map((node) => ({ node })), ...order.links.map((link) => ({ link }))];
}

/**
 * Where an arrow key moves from item `active` (an index into `flowItems`): on a node, Up and Down
 * go to the node above or below in its column (wrapping) and Right and Left to its largest outgoing
 * or incoming link; on a link, Right and Left go to its target or source, Up and Down to the
 * previous or next link from the same source. With nothing in focus it lands on the first item.
 * Returns `active` when there is nowhere to go.
 */
export function sankeyStep(
  result: Pick<SankeyResult, "nodes" | "links">,
  active: number | null,
  key: "ArrowLeft" | "ArrowRight" | "ArrowUp" | "ArrowDown",
): number | null {
  const items = flowItems(result);
  if (!items.length) return null;
  const item = active === null ? null : items[active];
  if (!item) return 0;
  const nodeItem = (index: number) => items.findIndex((it) => it.node === index);
  const linkItem = (index: number) => items.findIndex((it) => it.link === index);
  const largest = (list: readonly number[]) =>
    list.reduce(
      (best, l) => (best < 0 || result.links[l].value > result.links[best].value ? l : best),
      -1,
    );
  if (item.node !== undefined) {
    const n = result.nodes[item.node];
    if (key === "ArrowUp" || key === "ArrowDown") {
      const column = items
        .filter(
          (it): it is { node: number } =>
            it.node !== undefined && result.nodes[it.node].column === n.column,
        )
        .map((it) => it.node);
      const at = column.indexOf(n.index);
      const next = column[(at + (key === "ArrowDown" ? 1 : column.length - 1)) % column.length];
      return nodeItem(next);
    }
    const l = largest(key === "ArrowRight" ? n.outgoing : n.incoming);
    return l < 0 ? active : linkItem(l);
  }
  const l = result.links[item.link!];
  if (key === "ArrowRight") return nodeItem(l.target);
  if (key === "ArrowLeft") return nodeItem(l.source);
  const siblings = result.nodes[l.source].outgoing;
  const at = siblings.indexOf(l.index);
  return linkItem(
    siblings[(at + (key === "ArrowDown" ? 1 : siblings.length - 1)) % siblings.length],
  );
}

/**
 * Where each link's units end up: for every link, the share of its flow that finishes at each
 * terminal node (one with nothing leaving it), passing on through intermediate nodes in proportion
 * to what leaves them. Units that stop at an intermediate node (it takes in more than it sends on)
 * end there. Shares for a link sum to 1, in outcome order (top to bottom).
 */
export function outcomeShares(
  result: Pick<SankeyResult, "nodes" | "links">,
): { outcome: number; share: number }[][] {
  const { nodes, links } = result;
  const memo = new Map<number, Map<number, number>>();
  const into = (t: number, guard = 0): Map<number, number> => {
    const known = memo.get(t);
    if (known) return known;
    const n = nodes[t];
    const dist = new Map<number, number>();
    const whole = Math.max(n.value, n.outflow, 1e-12);
    if (!n.outgoing.length || guard > nodes.length) dist.set(t, 1);
    else {
      const stop = Math.max(0, whole - n.outflow) / whole;
      if (stop > 1e-12) dist.set(t, stop);
      for (const l of n.outgoing) {
        const k = links[l].value / whole;
        for (const [o, s] of into(links[l].target, guard + 1))
          dist.set(o, (dist.get(o) ?? 0) + k * s);
      }
    }
    memo.set(t, dist);
    return dist;
  };
  const rank = (o: number) => nodes[o].column * 1e6 + nodes[o].y0;
  return links.map((l) =>
    [...into(l.target)]
      .filter(([, share]) => share > 1e-12)
      .sort((a, b) => rank(a[0]) - rank(b[0]))
      .map(([outcome, share]) => ({ outcome, share })),
  );
}

export type FlowSlice = {
  key: string;
  link: number;
  /** The node whose colour it takes: the outcome it ends at, or the link's source or target. */
  colour: number;
  /** The terminal node it ends at, when coloured by outcome. */
  outcome: number | null;
  value: number;
  x0: number;
  x1: number;
  /** Top and bottom edges at the source end and the target end. */
  top: [number, number];
  bottom: [number, number];
};

/**
 * Each link as liquid: one band per link coloured by its source or target, or (by outcome) split
 * into slices by where its units end up, stacked in outcome order at both ends, so a path keeps one
 * colour all the way to its outcome.
 */
export function flowSlices(
  result: Pick<SankeyResult, "nodes" | "links">,
  colourBy: "outcome" | "source" | "target" = "outcome",
): FlowSlice[] {
  const shares = colourBy === "outcome" ? outcomeShares(result) : null;
  const out: FlowSlice[] = [];
  result.links.forEach((l, i) => {
    const top0 = l.y0 - l.width / 2,
      top1 = l.y1 - l.width / 2;
    if (!shares) {
      out.push({
        key: `${i}`,
        link: i,
        colour: colourBy === "source" ? l.source : l.target,
        outcome: null,
        value: l.value,
        x0: l.x0,
        x1: l.x1,
        top: [top0, top1],
        bottom: [top0 + l.width, top1 + l.width],
      });
      return;
    }
    let cum = 0;
    for (const { outcome, share } of shares[i]) {
      const a = cum * l.width,
        b = (cum + share) * l.width;
      cum += share;
      out.push({
        key: `${i}:${outcome}`,
        link: i,
        colour: outcome,
        outcome,
        value: l.value * share,
        x0: l.x0,
        x1: l.x1,
        top: [top0 + a, top1 + a],
        bottom: [top0 + b, top1 + b],
      });
    }
  });
  return out;
}
