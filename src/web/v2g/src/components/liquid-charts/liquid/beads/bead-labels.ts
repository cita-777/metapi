/*
Liquid Charts by Ojieame · https://liquid.ojieame.design · nathan@ojieame.design

Liquid Charts adaptation. Original foundation: Evil Charts by Gurbinder.
Upstream: ecbd6a5db7b25f9a7e070c02b2ef728c378eeb5c
MIT License

Copyright (c) 2026 Gurbinder
Copyright (c) 2026 NATEPAY, LLC (Liquid Charts additions)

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
 * Labels for beads (points, bubbles, tree and network nodes) that place themselves: each label
 * tries its sides in order, a few px off its bead's rim, keeps clear of every label already placed
 * and of the marks it must not cover, stays inside the bounds, and goes in priority order, so what
 * matters is shown and what doesn't fit is hidden rather than drawn over something. Optionally a
 * label that finds no room beside its bead tries further out, with a leader line back to the rim,
 * and picks the side that crosses fewest lines (a network's links). Pure.
 */

import { overlaps, settle, type Rect } from "@/components/liquid-charts/liquid/core/geometry";

export type BeadSide =
  | "right"
  | "left"
  | "above"
  | "below"
  | "above-right"
  | "above-left"
  | "below-right"
  | "below-left";

/** Right, left, above, below, then the diagonals. */
export const BEAD_SIDES: readonly BeadSide[] = [
  "right",
  "left",
  "above",
  "below",
  "above-right",
  "above-left",
  "below-right",
  "below-left",
];

/** Each side's direction from the bead's centre (diagonals a touch flatter than 45°). */
const VECTORS: Record<BeadSide, readonly [number, number]> = {
  right: [1, 0],
  left: [-1, 0],
  above: [0, -1],
  below: [0, 1],
  "above-right": [0.72, -0.7],
  "above-left": [-0.72, -0.7],
  "below-right": [0.72, 0.7],
  "below-left": [-0.72, 0.7],
};

export type BeadLabelRequest = {
  id: string;
  /** The bead it belongs to: centre and radius, px. */
  x: number;
  y: number;
  r: number;
  /** Measured label size, px. */
  width: number;
  height: number;
  /** Higher places first; 0 or below is never placed. Infinity for the item in focus. */
  priority: number;
  /** Sides to try, in order. Default `BEAD_SIDES`. */
  sides?: readonly BeadSide[];
};

export type BeadLabel = {
  id: string;
  visible: boolean;
  side: BeadSide;
  /** The label's top-left, px (rounded to 1/100 px). */
  left: number;
  top: number;
  /** From the bead's rim to the label, when it sits further out than the first distance. */
  leader: [number, number, number, number] | null;
};

/**
 * Where a label of `w` × `h` sits on `side` of a bead, `gap` px off its rim (its top-left): the
 * label's nearest edge, or corner for a diagonal, at that point.
 */
export function besideBead(
  x: number,
  y: number,
  r: number,
  w: number,
  h: number,
  side: BeadSide,
  gap = 5,
): { left: number; top: number } {
  const [dx, dy] = VECTORS[side];
  const ax = x + dx * (r + gap),
    ay = y + dy * (r + gap);
  return {
    left: dx > 0.1 ? ax : dx < -0.1 ? ax - w : ax - w / 2,
    top: dy > 0.1 ? ay : dy < -0.1 ? ay - h : ay - h / 2,
  };
}

/** True when a box and a circle overlap (the circle grown by `gap`). */
export function boxHitsCircle(box: Rect, cx: number, cy: number, r: number, gap = 0) {
  const nx = Math.max(box.left, Math.min(cx, box.right)),
    ny = Math.max(box.top, Math.min(cy, box.bottom));
  return Math.hypot(nx - cx, ny - cy) < r + gap;
}

/** True when the segment from (x0, y0) to (x1, y1) passes through a box (Liang–Barsky). */
export function segmentHitsBox(x0: number, y0: number, x1: number, y1: number, box: Rect): boolean {
  let t0 = 0,
    t1 = 1;
  const dx = x1 - x0,
    dy = y1 - y0;
  const edges: [number, number][] = [
    [-dx, x0 - box.left],
    [dx, box.right - x0],
    [-dy, y0 - box.top],
    [dy, box.bottom - y0],
  ];
  for (const [p, q] of edges) {
    if (p === 0) {
      if (q < 0) return false;
      continue;
    }
    const t = q / p;
    if (p < 0) {
      if (t > t1) return false;
      if (t > t0) t0 = t;
    } else {
      if (t < t0) return false;
      if (t < t1) t1 = t;
    }
  }
  return t0 <= t1;
}

/** True when segments ab and cd cross (touching does not count). */
function crosses(
  [ax, ay, bx, by]: readonly number[],
  [cx, cy, dx, dy]: readonly number[],
): boolean {
  const o = (px: number, py: number, qx: number, qy: number, rx: number, ry: number) =>
    Math.sign((qx - px) * (ry - py) - (qy - py) * (rx - px));
  return (
    o(ax, ay, bx, by, cx, cy) * o(ax, ay, bx, by, dx, dy) < 0 &&
    o(cx, cy, dx, dy, ax, ay) * o(cx, cy, dx, dy, bx, by) < 0
  );
}

/** True when a (short) leader passes through the rect's interior. */
function leaderHitsRect([x1, y1, x2, y2]: readonly number[], r: Rect): boolean {
  for (let k = 1; k < 8; k++) {
    const t = k / 8,
      x = x1 + (x2 - x1) * t,
      y = y1 + (y2 - y1) * t;
    if (x > r.left && x < r.right && y > r.top && y < r.bottom) return true;
  }
  return false;
}

/**
 * Places bead labels in priority order. Returns one entry per request, in request order; a label
 * with no room keeps its first side's spot, hidden, so it can fade out in place.
 *
 * - `bounds`: where labels may go.
 * - `obstacles`: rects a label must not cover (beads as boxes); a rect with the label's own `id` is
 *   skipped, so a label may touch its own bead.
 * - `beads`: circles a label keeps 1.5 px clear of, its own included.
 * - `lines`: polylines (flat x, y lists) labels would rather not sit on: of the sides that fit,
 *   the one crossing fewest wins, ties going to the side asked for first.
 * - `gap`: the room between two labels. Default 2.
 * - `distances`: rim-to-label distances to try, nearest first. Default `[5]`. Beyond the first, a
 *   label carries a leader back to its rim; leaders never cross each other or run through labels.
 */
export function placeBeadLabels(
  requests: readonly BeadLabelRequest[],
  {
    bounds,
    obstacles = [],
    beads = [],
    lines = [],
    gap = 2,
    distances = [5],
  }: {
    bounds: Rect;
    obstacles?: readonly { rect: Rect; id?: string }[];
    beads?: readonly { x: number; y: number; r: number }[];
    lines?: readonly (readonly number[])[];
    gap?: number;
    distances?: readonly number[];
  },
): BeadLabel[] {
  const first = distances[0] ?? 5;
  const result: BeadLabel[] = requests.map((r) => {
    const side = r.sides?.[0] ?? "right";
    const at = besideBead(r.x, r.y, r.r, r.width, r.height, side, first);
    return {
      id: r.id,
      visible: false,
      side,
      left: settle(at.left),
      top: settle(at.top),
      leader: null,
    };
  });
  const order = requests
    .map((_, i) => i)
    .filter((i) => requests[i].priority > 0)
    .sort((a, b) => {
      const pa = requests[a].priority,
        pb = requests[b].priority;
      return pa === pb ? a - b : pb > pa ? 1 : -1;
    });
  const crossings = (box: Rect) => {
    let count = 0;
    for (const line of lines)
      for (let i = 2; i < line.length; i += 2)
        if (segmentHitsBox(line[i - 2], line[i - 1], line[i], line[i + 1], box)) {
          count++;
          break;
        }
    return count;
  };
  const placed: Rect[] = [];
  const leaders: number[][] = [];
  for (const i of order) {
    const r = requests[i];
    const sides = r.sides ?? BEAD_SIDES;
    for (const d of distances) {
      const far = d > first + 1e-6;
      let best: {
          side: BeadSide;
          rect: Rect;
          leader: [number, number, number, number] | null;
        } | null = null,
        fewest = Infinity;
      for (const side of sides) {
        const [dx, dy] = VECTORS[side];
        const at = besideBead(r.x, r.y, r.r, r.width, r.height, side, d);
        const rect: Rect = {
          left: at.left,
          top: at.top,
          right: at.left + r.width,
          bottom: at.top + r.height,
        };
        if (
          rect.left < bounds.left ||
          rect.top < bounds.top ||
          rect.right > bounds.right ||
          rect.bottom > bounds.bottom
        )
          continue;
        if (placed.some((p) => overlaps(rect, p, gap))) continue;
        if (obstacles.some((o) => o.id !== r.id && overlaps(rect, o.rect, 0))) continue;
        if (beads.some((b) => boxHitsCircle(rect, b.x, b.y, b.r, 1.5))) continue;
        let leader: [number, number, number, number] | null = null;
        if (far) {
          const ax = r.x + dx * (r.r + d),
            ay = r.y + dy * (r.r + d);
          leader = [
            r.x + dx * (r.r + 1.5),
            r.y + dy * (r.r + 1.5),
            Math.max(rect.left, Math.min(ax, rect.right)),
            Math.max(rect.top, Math.min(ay, rect.bottom)),
          ];
          if (leaders.some((l) => crosses(l, leader!))) continue;
          if (placed.some((p) => leaderHitsRect(leader!, p))) continue;
        }
        const cost = lines.length ? crossings(rect) : 0;
        if (cost < fewest) {
          fewest = cost;
          best = { side, rect, leader };
          if (cost === 0) break;
        }
      }
      if (!best) continue;
      placed.push(best.rect);
      if (best.leader) leaders.push(best.leader);
      result[i] = {
        id: r.id,
        visible: true,
        side: best.side,
        left: settle(best.rect.left),
        top: settle(best.rect.top),
        leader: best.leader ? (best.leader.map(settle) as [number, number, number, number]) : null,
      };
      break;
    }
  }
  return result;
}
