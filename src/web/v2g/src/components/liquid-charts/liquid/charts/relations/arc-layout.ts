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
 * Arc diagram layout: nodes along a line (grouped, or in a given order), each a bead sized by its
 * degree or value, and links as arcs over (or under) the line whose stroke width shows their
 * weight. Points along an arc for drawing it in, the arc and node under a point, and arrow-key
 * stepping. Pure functions.
 */

export type ArcNodeDatum = {
  /** The node's key in links. */
  key: string;
  name?: string;
  /** Its group: the key of its colour and name in `config`, and what `order="group"` sorts by. */
  group?: string;
  /** What `size="value"` sizes it by (default: the sum of its links' weights). */
  value?: number;
};
export type ArcLinkDatum = {
  source: string;
  target: string;
  /** Weight (default 1). */
  value?: number;
  /** Over or under the line; overrides `arcs`. */
  side?: "above" | "below";
};

export type ArcNode = {
  index: number;
  key: string;
  name: string;
  group: string;
  x: number;
  r: number;
  /** How many links it has, and their summed weight. */
  degree: number;
  weight: number;
  /** What it is sized by. */
  value: number;
};
export type ArcLink = {
  index: number;
  /** `source>target`. */
  key: string;
  source: number;
  target: number;
  value: number;
  side: "above" | "below";
  /** The arc's middle and its half-span along the line, and its height. */
  cx: number;
  rx: number;
  ry: number;
  /** Stroke width, px. */
  width: number;
};
export type ArcLayout = {
  nodes: ArcNode[];
  links: ArcLink[];
  /** The line's y, and where arcs under it start (beneath the labels). */
  baseline: number;
  below: number;
  /** Px between neighbouring nodes. */
  step: number;
  groups: string[];
};

export type ArcLayoutOptions = {
  width: number;
  /** The line's y. */
  baseline: number;
  /** Px above the line arcs may rise, and below `below` they may hang. */
  up: number;
  down?: number;
  /** Where arcs under the line start (default: the line). */
  below?: number;
  order?: "group" | "given";
  /** Group order (default: first appearance). */
  groups?: readonly string[];
  size?: "degree" | "value";
  /** Arcs over the line, or `split`: links whose source sits left of their target over it, the
   * rest under it (a direction). A link's own `side` wins. */
  arcs?: "above" | "split";
  radius?: readonly [number, number];
  stroke?: readonly [number, number];
  /** Extra space between groups, as a share of the step between nodes. */
  groupGap?: number;
};

/** Lays out the nodes and arcs. Unknown keys, links to themselves and non-positive weights are
 * dropped; repeated pairs (in either direction when undirected) are summed per direction. */
export function arcLayout(
  nodeData: readonly ArcNodeDatum[],
  linkData: readonly ArcLinkDatum[],
  {
    width,
    baseline,
    up,
    down = 0,
    below = baseline,
    order = "group",
    groups: groupOrder,
    size = "degree",
    arcs = "above",
    radius = [3, 10],
    stroke = [1, 6],
    groupGap = 0.9,
  }: ArcLayoutOptions,
): ArcLayout {
  const seen = new Set<string>();
  const data = nodeData.filter((n) => !seen.has(n.key) && seen.add(n.key));
  const groups = [...new Set([...(groupOrder ?? []), ...data.map((n) => n.group ?? n.key)])];
  const rank = new Map(groups.map((g, i) => [g, i]));
  const sorted =
    order === "group"
      ? data
          .map((n, i) => ({ n, i }))
          .sort(
            (a, b) =>
              rank.get(a.n.group ?? a.n.key)! - rank.get(b.n.group ?? b.n.key)! || a.i - b.i,
          )
          .map(({ n }) => n)
      : data;
  const at = new Map(sorted.map((n, i) => [n.key, i]));

  // Links: clean and merge.
  const merged = new Map<string, ArcLinkDatum & { value: number }>();
  for (const l of linkData) {
    const s = at.get(l.source),
      t = at.get(l.target);
    const value = l.value ?? 1;
    if (s === undefined || t === undefined || s === t || !Number.isFinite(value) || value <= 0)
      continue;
    const key = `${l.source}>${l.target}`;
    const m = merged.get(key);
    if (m) m.value += value;
    else merged.set(key, { ...l, value });
  }
  const degree = sorted.map(() => 0),
    weight = sorted.map(() => 0);
  for (const l of merged.values()) {
    const s = at.get(l.source)!,
      t = at.get(l.target)!;
    degree[s]++;
    degree[t]++;
    weight[s] += l.value;
    weight[t] += l.value;
  }

  // Positions: an even step, with extra room between groups.
  const n = sorted.length;
  const breaks =
    order === "group"
      ? sorted.reduce(
          (count, node, i) =>
            i > 0 && (node.group ?? node.key) !== (sorted[i - 1].group ?? sorted[i - 1].key)
              ? count + 1
              : count,
          0,
        )
      : 0;
  const [rMin, rMaxWanted] = radius;
  const units = Math.max(1, n - 1 + breaks * groupGap);
  let step = n > 1 ? (width - 2 * rMaxWanted) / units : 0;
  const rMax = Math.max(rMin, Math.min(rMaxWanted, step > 0 ? step * 0.42 : rMaxWanted));
  step = n > 1 ? Math.max(0, (width - 2 * rMax) / units) : 0;
  const measure = sorted.map((node, i) =>
    size === "value" ? Math.max(0, node.value ?? weight[i]) : degree[i],
  );
  const most = Math.max(0, ...measure);
  let x = n > 1 ? rMax : width / 2;
  const nodes: ArcNode[] = sorted.map((node, i) => {
    if (i > 0) {
      x += step;
      if (
        order === "group" &&
        (node.group ?? node.key) !== (sorted[i - 1].group ?? sorted[i - 1].key)
      )
        x += step * groupGap;
    }
    return {
      index: i,
      key: node.key,
      name: node.name ?? node.key,
      group: node.group ?? node.key,
      x,
      r: most > 0 ? rMin + (rMax - rMin) * Math.sqrt(measure[i] / most) : rMin,
      degree: degree[i],
      weight: weight[i],
      value: measure[i],
    };
  });

  // Arcs: one height scale per side, so every arc keeps its shape and the widest fits.
  const raw = [...merged.values()].map((l) => {
    const s = at.get(l.source)!,
      t = at.get(l.target)!;
    const side: "above" | "below" = l.side ?? (arcs === "split" && s > t ? "below" : "above");
    return { l, s, t, side, rx: Math.abs(nodes[t].x - nodes[s].x) / 2 };
  });
  const widest = (side: "above" | "below") =>
    raw.filter((a) => a.side === side).reduce((m, a) => Math.max(m, a.rx), 0);
  const kUp = widest("above") > 0 ? Math.min(1, Math.max(0, up) / widest("above")) : 1;
  const kDown = widest("below") > 0 ? Math.min(1, Math.max(0, down) / widest("below")) : 1;
  const heaviest = Math.max(0, ...raw.map((a) => a.l.value));
  const [wMin, wMax] = stroke;
  const links: ArcLink[] = raw
    .sort((a, b) => b.l.value - a.l.value || a.s - b.s || a.t - b.t)
    .map((a, i) => ({
      index: i,
      key: `${a.l.source}>${a.l.target}`,
      source: a.s,
      target: a.t,
      value: a.l.value,
      side: a.side,
      cx: (nodes[a.s].x + nodes[a.t].x) / 2,
      rx: a.rx,
      ry: a.rx * (a.side === "above" ? kUp : kDown),
      width: heaviest > 0 ? wMin + (wMax - wMin) * (a.l.value / heaviest) : wMin,
    }));
  return { nodes, links, baseline, below, step, groups };
}

/** A point on the arc, `t` from its source end (0) to its target end (1). */
export function arcPoint(
  link: Pick<ArcLink, "cx" | "rx" | "ry" | "side">,
  fromLeft: boolean,
  baseline: number,
  t: number,
) {
  const phi = Math.PI * Math.max(0, Math.min(1, t));
  const x = link.cx + (fromLeft ? -1 : 1) * link.rx * Math.cos(phi);
  const y = baseline + (link.side === "above" ? -1 : 1) * link.ry * Math.sin(phi);
  return { x, y };
}

/** The arc drawn from its source up to `share` of the way, as SVG path data. */
export function arcPath(
  link: Pick<ArcLink, "cx" | "rx" | "ry" | "side">,
  fromLeft: boolean,
  baseline: number,
  share = 1,
): string {
  const steps = Math.max(10, Math.min(72, Math.round(link.rx / 3)));
  const end = Math.max(0, Math.min(1, share));
  const count = Math.max(1, Math.ceil(steps * end));
  let d = "";
  for (let i = 0; i <= count; i++) {
    const p = arcPoint(link, fromLeft, baseline, (end * i) / count);
    d += `${i ? "L" : "M"}${Math.round(p.x * 100) / 100} ${Math.round(p.y * 100) / 100}`;
  }
  return d;
}

/** The arc under a point (within half its stroke plus `slack` px), nearest first; null if none. */
export function arcAt(
  layout: Pick<ArcLayout, "links" | "nodes" | "baseline" | "below">,
  x: number,
  y: number,
  slack = 4,
): number | null {
  let best: number | null = null,
    nearest = Infinity;
  for (const l of layout.links) {
    const base = l.side === "above" ? layout.baseline : layout.below;
    const dy = l.side === "above" ? base - y : y - base;
    if (dy < -2) continue;
    const dx = x - l.cx;
    const rx = Math.max(l.rx, 0.5),
      ry = Math.max(l.ry, 0.5);
    // Distance to the ellipse, to first order: |f| / |∇f|.
    const f = (dx / rx) ** 2 + (Math.max(0, dy) / ry) ** 2 - 1;
    const g = 2 * Math.hypot(dx / (rx * rx), Math.max(0, dy) / (ry * ry));
    const distance = g > 1e-9 ? Math.abs(f) / g : Infinity;
    if (distance <= l.width / 2 + slack && distance < nearest - 0.5) {
      nearest = distance;
      best = l.index;
    }
  }
  return best;
}

/** The node nearest a point along the line, within half a step (or its bead), if the point is
 * near the line or the labels under it; null otherwise. */
export function nodeAt(
  layout: Pick<ArcLayout, "nodes" | "baseline" | "step">,
  x: number,
  y: number,
  below = 22,
): number | null {
  let best: number | null = null,
    nearest = Infinity;
  for (const node of layout.nodes) {
    const reach = Math.max(node.r + 4, Math.min(layout.step / 2, 18));
    const dx = Math.abs(x - node.x);
    if (dx > reach) continue;
    if (y < layout.baseline - node.r - 6 || y > layout.baseline + node.r + below) continue;
    if (dx < nearest) {
      nearest = dx;
      best = node.index;
    }
  }
  return best;
}

/** A node's links, ordered by where the other end sits along the line. */
export function nodeLinks(layout: Pick<ArcLayout, "links" | "nodes">, node: number): number[] {
  const other = (l: ArcLink) => (l.source === node ? l.target : l.source);
  return layout.links
    .filter((l) => l.source === node || l.target === node)
    .sort((a, b) => layout.nodes[other(a)].x - layout.nodes[other(b)].x || a.index - b.index)
    .map((l) => l.index);
}

/**
 * Arrow keys on an arc diagram. Items are the nodes (along the line), then the links. Left and
 * Right move along the line (from a link, from its home node); Up and Down step through the home
 * node's links by where they lead, and back to the node at either end.
 */
export function arcStep(
  layout: Pick<ArcLayout, "links" | "nodes">,
  active: number | null,
  key: string,
  home: number | null,
): number | null {
  const n = layout.nodes.length;
  if (!n) return null;
  const homeOf = (index: number | null) => {
    if (index === null) return 0;
    if (index < n) return index;
    const l = layout.links[index - n];
    if (!l) return 0;
    return home !== null && (l.source === home || l.target === home) ? home : l.source;
  };
  if (key === "ArrowRight" || key === "ArrowLeft") {
    if (active === null) return key === "ArrowRight" ? 0 : n - 1;
    const step = key === "ArrowRight" ? 1 : -1;
    return (homeOf(active) + step + n) % n;
  }
  if (key === "ArrowDown" || key === "ArrowUp") {
    const node = homeOf(active);
    const ring = [node, ...nodeLinks(layout, node).map((l) => l + n)];
    if (ring.length === 1) return node;
    const at = active === null ? 0 : Math.max(0, ring.indexOf(active));
    const step = key === "ArrowDown" ? 1 : -1;
    return ring[(at + step + ring.length) % ring.length];
  }
  if (key === "Home") return 0;
  if (key === "End") return n - 1;
  return active;
}
