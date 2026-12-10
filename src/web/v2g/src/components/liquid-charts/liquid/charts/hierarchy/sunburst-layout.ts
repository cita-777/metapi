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
 * Sunburst layout: rings of a tree, one ring per level below the root in view, each part's angle
 * its exact share of the whole (so a parent's arc is exactly the sum of its children's). Radii for
 * the rings, the arc under a point, and whether a label fits inside an arc. Pure functions.
 */

import { angleOf, TAU } from "@/components/liquid-charts/liquid/core/arc";
import type { TreeNode } from "./tree";

export type SunburstArc = {
  id: string;
  node: TreeNode;
  /** 1 for the innermost ring. */
  level: number;
  /** Clockwise radians from 12 o'clock. */
  start: number;
  end: number;
  mid: number;
};

export type SunburstRing = { inner: number; outer: number; radius: number; width: number };

/**
 * Arcs for `view`'s parts down to `levels` rings. Angles are proportional to value from `from`
 * over `span` (a whole turn by default); children share their parent's arc in order. Parts with no
 * value have zero-width arcs. Arcs come ring by ring, inside out, in angle order.
 */
export function sunburstLayout(
  view: TreeNode,
  { levels = 2, from = 0, span = TAU }: { levels?: number; from?: number; span?: number } = {},
): SunburstArc[] {
  const rings: SunburstArc[][] = Array.from({ length: Math.max(0, levels) }, () => []);
  if (view.value <= 0 || !levels) return [];
  const scale = span / view.value;
  const walk = (node: TreeNode, start: number, level: number) => {
    let cursor = start;
    for (const child of node.children) {
      const end = cursor + child.value * scale;
      rings[level - 1].push({
        id: child.id,
        node: child,
        level,
        start: cursor,
        end,
        mid: (cursor + end) / 2,
      });
      if (level < levels) walk(child, cursor, level + 1);
      cursor = end;
    }
  };
  walk(view, from, 1);
  return rings.flat();
}

/**
 * Ring radii from a centre hole out to `outer`: the hole is `hole` × outer; rings share what is
 * left, `gap` px apart. The outermost ring is a little thinner than the others when there are
 * three, so the detail ring doesn't dominate.
 */
export function sunburstRings(
  outer: number,
  levels: number,
  { hole = 0.38, gap = 3 }: { hole?: number; gap?: number } = {},
): SunburstRing[] {
  if (levels <= 0 || outer <= 0) return [];
  const inner = Math.max(0, Math.min(0.9, hole)) * outer;
  const room = Math.max(levels * 2, outer - inner - gap * (levels - 1));
  const weights =
    levels >= 3 ? [1.08, 1, 0.92, ...Array(levels - 3).fill(0.9)] : Array(levels).fill(1);
  const total = weights.reduce((a: number, b: number) => a + b, 0);
  const rings: SunburstRing[] = [];
  let r = inner;
  for (let i = 0; i < levels; i++) {
    const width = (room * weights[i]) / total;
    rings.push({ inner: r, outer: r + width, radius: r + width / 2, width });
    r += width + gap;
  }
  return rings;
}

/** The arc under a point (by index into `arcs`), or null: the ring by radius, then the arc by
 * angle. `slack` px widens each ring so its gaps still count. */
export function arcAt(
  arcs: readonly SunburstArc[],
  rings: readonly SunburstRing[],
  cx: number,
  cy: number,
  x: number,
  y: number,
  slack = 1.5,
): number | null {
  const r = Math.hypot(x - cx, y - cy);
  const level = rings.findIndex((ring) => r >= ring.inner - slack && r <= ring.outer + slack) + 1;
  if (!level) return null;
  const angle = angleOf(cx, cy, x, y);
  for (let i = 0; i < arcs.length; i++) {
    const arc = arcs[i];
    if (arc.level !== level || arc.end - arc.start <= 1e-9) continue;
    const a = (((angle - arc.start) % TAU) + TAU) % TAU;
    if (a < arc.end - arc.start) return i;
  }
  return null;
}

/** True when a label of `width` × `height` px fits inside an arc of `span` radians on a ring,
 * set level at the ring's middle (the chord at its inner edge is where it must fit). */
export function arcLabelFits(
  span: number,
  ring: Pick<SunburstRing, "radius" | "width">,
  width: number,
  height: number,
  pad = 6,
) {
  if (height + 4 > ring.width) return false;
  const r = Math.max(0, ring.radius - height / 2);
  const chord = span >= Math.PI ? 2 * r : 2 * r * Math.sin(span / 2);
  return width + pad * 2 <= chord;
}

/** Heights for the tilted view from each part's second measure, `low` to `high` px, with zero
 * (or the smallest measure, when every measure is above zero) at `low`. Missing measures sit at
 * the middle height. */
export function measureHeights(
  measures: readonly (number | undefined)[],
  low: number,
  high: number,
): number[] {
  const known = measures.filter((m): m is number => m !== undefined && Number.isFinite(m));
  if (!known.length) return measures.map(() => (low + high) / 2);
  const lo = Math.min(0, ...known),
    hi = Math.max(0, ...known);
  if (hi - lo < 1e-12) return measures.map(() => (low + high) / 2);
  return measures.map((m) =>
    m === undefined || !Number.isFinite(m)
      ? (low + high) / 2
      : low + ((m - lo) / (hi - lo)) * (high - low),
  );
}

/**
 * Where an arrow key moves from arc `active` (an index into `arcs`): Right and Left go round its
 * ring (clockwise and back, wrapping), Up goes out to its largest part, Down back in to its parent.
 * Zero-width arcs are skipped. With nothing in focus, any arrow lands on the first arc. Returns
 * `active` when there is nowhere to go.
 */
export function sunburstStep(
  arcs: readonly SunburstArc[],
  active: number | null,
  key: "ArrowLeft" | "ArrowRight" | "ArrowUp" | "ArrowDown",
): number | null {
  const live = arcs.map((_, i) => i).filter((i) => arcs[i].end - arcs[i].start > 1e-9);
  if (!live.length) return null;
  const focus = active === null ? null : arcs[active];
  if (!focus) return live[0];
  if (key === "ArrowRight" || key === "ArrowLeft") {
    const ring = live.filter((i) => arcs[i].level === focus.level);
    const at = ring.indexOf(active!);
    if (at < 0) return active;
    return ring[(at + (key === "ArrowRight" ? 1 : ring.length - 1)) % ring.length];
  }
  if (key === "ArrowUp") {
    // Arcs come largest first within a parent, so the first child is the largest.
    const child = live.find((i) => arcs[i].node.parent === focus.node);
    return child ?? active;
  }
  const parent = live.find((i) => arcs[i].node === focus.node.parent);
  return parent ?? active;
}

export type SunburstTrack = {
  /** The arc's ring, flat: its middle radius and width. */
  radius: number;
  width: number;
  /** The same ring in the tilted view. */
  tilted: { radius: number; width: number };
  /** Where the arc's glass comes from when it arrives on a drill. */
  from: { radius: number; width: number };
};

/**
 * Each arc's track in the one glass canvas every ring shares: its level's ring, flat and tilted
 * (levels past the last ring take the outermost). An arc that arrives on a drill slides in from
 * beyond the edge going in (`goingIn`), or grows out of the hole coming back out.
 */
export function sunburstTracks(
  arcs: readonly Pick<SunburstArc, "level">[],
  rings: readonly SunburstRing[],
  tiltRings: readonly SunburstRing[],
  { goingIn, outer }: { goingIn: boolean; outer: number },
): SunburstTrack[] {
  const fallback: SunburstRing = { inner: 8, outer: 12, radius: 10, width: 4 };
  const last = rings[rings.length - 1] ?? fallback;
  const tiltLast = tiltRings[tiltRings.length - 1] ?? last;
  const hole = rings[0] ?? fallback;
  return arcs.map((arc) => {
    const ring = rings[arc.level - 1] ?? last;
    const tilt = tiltRings[arc.level - 1] ?? tiltLast;
    return {
      radius: ring.radius,
      width: ring.width,
      tilted: { radius: tilt.radius, width: tilt.width },
      from: goingIn
        ? { radius: outer + ring.width * 0.8, width: ring.width * 0.6 }
        : { radius: hole.inner * 0.7, width: hole.width * 0.4 },
    };
  });
}
