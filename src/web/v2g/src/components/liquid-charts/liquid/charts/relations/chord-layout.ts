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
 * Chord layout: groups round a circle, each arc as long as what it sends (or, directed, sends and
 * receives), and chords between them as ribbons whose ends are as wide as their flows. Ribbon
 * geometry (the same family of curves the liquid shader meshes), the ribbon under a point, labels
 * round the rim that never collide, where the tooltip goes, and arrow-key stepping. Pure functions.
 *
 * Angles are clockwise radians from 12 o'clock, as everywhere in the core.
 */

import { clamp, overlaps, settle, type Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { normAngle, polar, TAU, type Point } from "@/components/liquid-charts/liquid/core/arc";

export type ChordGroupDatum = {
  /** The group's key in `config` (its colour and label) and in flows. */
  key: string;
  /** A display name when the config has no label. */
  name?: string;
};
export type ChordFlowDatum = { source: string; target: string; value: number };

export type ChordGroup = {
  index: number;
  key: string;
  /** The arc, padding already taken out. */
  start: number;
  end: number;
  /** What it sends (to others and itself), what it receives, and what stays within it. */
  out: number;
  in: number;
  self: number;
  /** The arc's size: what it sends, or, directed, what it sends plus what it receives. */
  value: number;
};
export type ChordEnd = { group: number; start: number; end: number; value: number };
export type Chord = {
  index: number;
  /** `a>b` directed (a flow from a to b), `a~b` undirected (a pair, in group order). */
  key: string;
  /** Undirected: the side that sends more (ties: the earlier group); each end is as wide as what
   * its group sends to the other. Directed: the origin, and both ends are the flow. */
  source: ChordEnd;
  target: ChordEnd;
  /** What flows source → target, and back again (0 when nothing does). */
  forward: number;
  backward: number;
  self: boolean;
};
export type ChordLayout = {
  groups: ChordGroup[];
  chords: Chord[];
  /** Everything that flows, each flow once. */
  total: number;
  directed: boolean;
};

export type ChordOptions = {
  directed?: boolean;
  /** Radians of padding between groups (default 0.04). */
  padAngle?: number;
  /** Groups as given (default) or largest first. */
  sort?: "given" | "total";
  /** Where the first group starts, radians clockwise from 12 o'clock (default 0). */
  startAngle?: number;
};

const finite = (value: number) => Number.isFinite(value) && value > 0;

/** The cleaned flow matrix: unknown keys, non-finite and non-positive values dropped, repeated
 * pairs summed. `m[i][j]` flows from group i to group j. */
export function flowMatrix(
  groups: readonly ChordGroupDatum[],
  flows: readonly ChordFlowDatum[],
): { keys: string[]; matrix: number[][] } {
  const keys: string[] = [];
  const at = new Map<string, number>();
  for (const g of groups) {
    if (at.has(g.key)) continue;
    at.set(g.key, keys.length);
    keys.push(g.key);
  }
  const matrix = keys.map(() => keys.map(() => 0));
  for (const f of flows) {
    const i = at.get(f.source),
      j = at.get(f.target);
    if (i === undefined || j === undefined || !finite(f.value)) continue;
    matrix[i][j] += f.value;
  }
  return { keys, matrix };
}

/**
 * Lays groups round the circle and chords between them. Within a group, the ends are ordered by
 * where their partner sits (counter-clockwise neighbours first), so ribbons leave towards their
 * partners and cross as little as they can; directed, each partner's outgoing end comes just
 * before its incoming one, so a pair's two ribbons nest instead of crossing.
 */
export function chordLayout(
  groupData: readonly ChordGroupDatum[],
  flowData: readonly ChordFlowDatum[],
  { directed = false, padAngle = 0.04, sort = "given", startAngle = 0 }: ChordOptions = {},
): ChordLayout {
  const { keys, matrix: raw } = flowMatrix(groupData, flowData);
  const n0 = keys.length;
  const rowSum = (m: number[][], i: number) => m[i].reduce((s, v) => s + v, 0);
  const colSum = (m: number[][], j: number) => m.reduce((s, row) => s + row[j], 0);
  // Order: as given, or by size (stable).
  let order = keys.map((_, i) => i);
  if (sort === "total") {
    const size = (i: number) => rowSum(raw, i) + (directed ? colSum(raw, i) : 0);
    order = [...order].sort((a, b) => size(b) - size(a) || a - b);
  }
  const ordered = order.map((i) => keys[i]);
  const m = order.map((i) => order.map((j) => raw[i][j]));
  const n = n0;
  const out = m.map((_, i) => rowSum(m, i));
  const into = m.map((_, j) => colSum(m, j));
  const value = out.map((o, i) => (directed ? o + into[i] : o));
  const sum = value.reduce((s, v) => s + v, 0);
  const total = m.reduce((s, row) => s + row.reduce((a, b) => a + b, 0), 0);

  const groups: ChordGroup[] = ordered.map((key, i) => ({
    index: i,
    key,
    start: startAngle,
    end: startAngle,
    out: out[i],
    in: into[i],
    self: m[i][i],
    value: value[i],
  }));
  if (!(sum > 0)) return { groups, chords: [], total: 0, directed };

  const shown = value.filter((v) => v > 0).length;
  // Padding never takes more than half the circle.
  const pad = Math.max(0, Math.min(padAngle, (TAU * 0.5) / Math.max(1, shown)));
  const k = (TAU - pad * shown) / sum;

  /** Ends in group i: [partner, outgoing?, value], by partner position (counter-clockwise
   * neighbours first, itself last). */
  type End = { partner: number; outgoing: boolean; value: number; start: number; end: number };
  const ends: End[][] = [];
  let angle = startAngle;
  for (let i = 0; i < n; i++) {
    const g = groups[i];
    const list: End[] = [];
    const partners: number[] = [];
    for (let r = n - 1; r >= 1; r--) partners.push((i + r) % n);
    partners.push(i);
    for (const j of partners) {
      if (directed) {
        if (m[i][j] > 0)
          list.push({ partner: j, outgoing: true, value: m[i][j], start: 0, end: 0 });
        if (m[j][i] > 0)
          list.push({ partner: j, outgoing: false, value: m[j][i], start: 0, end: 0 });
      } else if (m[i][j] > 0 || m[j][i] > 0) {
        list.push({ partner: j, outgoing: true, value: m[i][j], start: 0, end: 0 });
      }
    }
    g.start = angle;
    for (const e of list) {
      e.start = angle;
      angle += e.value * k;
      e.end = angle;
    }
    g.end = angle;
    if (value[i] > 0) angle += pad;
    ends.push(list);
  }

  const endOf = (i: number, j: number, outgoing: boolean): ChordEnd => {
    const e = ends[i].find((x) => x.partner === j && x.outgoing === outgoing);
    return e
      ? { group: i, start: e.start, end: e.end, value: e.value }
      : { group: i, start: groups[i].start, end: groups[i].start, value: 0 };
  };

  const chords: Chord[] = [];
  if (directed) {
    for (let i = 0; i < n; i++)
      for (const e of ends[i]) {
        if (!e.outgoing) continue;
        const j = e.partner;
        chords.push({
          index: chords.length,
          key: `${ordered[i]}>${ordered[j]}`,
          source: { group: i, start: e.start, end: e.end, value: e.value },
          target: endOf(j, i, false),
          forward: m[i][j],
          backward: i === j ? m[i][i] : m[j][i],
          self: i === j,
        });
      }
  } else {
    for (let i = 0; i < n; i++)
      for (let j = i; j < n; j++) {
        if (!(m[i][j] > 0 || m[j][i] > 0)) continue;
        if (i === j) {
          // A group's flow to itself: its one end, split in two, joined by a loop.
          const e = endOf(i, i, true);
          const mid = (e.start + e.end) / 2;
          chords.push({
            index: chords.length,
            key: `${ordered[i]}~${ordered[i]}`,
            source: { ...e, end: mid },
            target: { ...e, start: mid },
            forward: m[i][i],
            backward: m[i][i],
            self: true,
          });
          continue;
        }
        const a = endOf(i, j, true),
          b = endOf(j, i, true);
        const forward = a.value >= b.value;
        chords.push({
          index: chords.length,
          key: `${ordered[i]}~${ordered[j]}`,
          source: forward ? a : b,
          target: forward ? b : a,
          forward: forward ? m[i][j] : m[j][i],
          backward: forward ? m[j][i] : m[i][j],
          self: false,
        });
      }
  }
  return { groups, chords, total, directed };
}

/* ——— Ribbon geometry ——— */

/** A ribbon in plot px: its circle, its two ends' angles and an optional arrowhead at the target. */
export type RibbonGeometry = {
  cx: number;
  cy: number;
  radius: number;
  source: readonly [number, number];
  target: readonly [number, number];
  /** Px the target end's corners stand back from the rim, its middle touching it: an arrowhead. */
  head?: number;
};

/** How far a curve's control point stands out from the centre, as a share of the radius, for
 * ends `distance` radians apart (0 … π): opposite ends pass through the centre, near ones stay
 * close to the rim instead of diving to the centre and back (which reads as a slit). */
export const bendOf = (distance: number) => 0.95 * Math.max(0, 1 - distance / Math.PI) ** 1.7;

/** The control point of the curve between two points on the rim, at angles `from` and `to`: out
 * from the centre towards their middle (the short way round), by `bendOf` their distance. */
export function curveControl(
  cx: number,
  cy: number,
  radius: number,
  from: number,
  to: number,
): Point {
  let d = normAngle(to - from);
  let middle = from + d / 2;
  if (d > Math.PI) {
    d = TAU - d;
    middle = to + d / 2;
  }
  return polar(cx, cy, radius * bendOf(d), middle);
}

/**
 * A point on the ribbon. `v` runs across (0 one edge, 1 the other) and `u` along it (0 the
 * source end, 1 the target). Each `v` is a quadratic curve from its point on the source arc to its
 * point on the target arc, bowed towards the centre by `curveControl`, so the ends follow the
 * arcs exactly and the two edges are the curves at v = 0 and v = 1.
 */
export function ribbonPoint(r: RibbonGeometry, u: number, v: number): Point {
  const [a0, a1] = r.source,
    [b0, b1] = r.target;
  const head = r.head ?? 0;
  const as = a0 + (a1 - a0) * v,
    at = b1 + (b0 - b1) * v;
  const s = polar(r.cx, r.cy, r.radius, as);
  const t = polar(r.cx, r.cy, r.radius - head * Math.abs(2 * v - 1), at);
  const c = curveControl(r.cx, r.cy, r.radius, as, at);
  const w0 = (1 - u) * (1 - u),
    w1 = 2 * u * (1 - u),
    w2 = u * u;
  return { x: w0 * s.x + w1 * c.x + w2 * t.x, y: w0 * s.y + w1 * c.y + w2 * t.y };
}

const f2 = (value: number) => String(settle(value));

/** The ribbon's outline as an SVG path: both edges are exact quadratics, the ends exact arcs (or
 * the arrowhead's two lines). */
export function ribbonPath(r: RibbonGeometry): string {
  const [a0, a1] = r.source,
    [b0, b1] = r.target;
  const R = r.radius,
    head = r.head ?? 0;
  const p = (radius: number, angle: number) => {
    const at = polar(r.cx, r.cy, radius, angle);
    return `${f2(at.x)} ${f2(at.y)}`;
  };
  const q = (from: number, to: number) => {
    const c = curveControl(r.cx, r.cy, R, from, to);
    return `${f2(c.x)} ${f2(c.y)}`;
  };
  const arc = (from: number, to: number) =>
    `A${f2(R)} ${f2(R)} 0 ${Math.abs(to - from) > Math.PI ? 1 : 0} ${to > from ? 1 : 0} ${p(R, to)}`;
  let d = `M${p(R, a0)}Q${q(a0, b1)} ${p(R - head, b1)}`;
  if (head > 0) d += `L${p(R, (b0 + b1) / 2)}L${p(R - head, b0)}`;
  else if (b1 - b0 > 1e-6) d += arc(b1, b0);
  d += `Q${q(a1, b0)} ${p(R, a1)}`;
  if (a1 - a0 > 1e-6) d += arc(a1, a0);
  return `${d}Z`;
}

/** The ribbon's outline as points, `steps` along each edge (for hit tests). */
export function ribbonOutline(r: RibbonGeometry, steps = 24): Point[] {
  const points: Point[] = [];
  for (let i = 0; i <= steps; i++) points.push(ribbonPoint(r, i / steps, 0));
  for (let i = 1; i <= 4; i++) points.push(ribbonPoint(r, 1, i / 4));
  for (let i = steps - 1; i >= 0; i--) points.push(ribbonPoint(r, i / steps, 1));
  for (let i = 3; i >= 1; i--) points.push(ribbonPoint(r, 0, i / 4));
  return points;
}

/** True when the point is inside the polygon (even-odd). */
export function insidePolygon(points: readonly Point[], x: number, y: number): boolean {
  let inside = false;
  for (let i = 0, j = points.length - 1; i < points.length; j = i++) {
    const a = points[i],
      b = points[j];
    if (a.y > y !== b.y > y && x < ((b.x - a.x) * (y - a.y)) / (b.y - a.y || 1e-12) + a.x)
      inside = !inside;
  }
  return inside;
}

/** The group whose arc (between radii `inner` and `outer`, with `slack` px either side) is under
 * the point, or null. */
export function groupAt(
  groups: readonly Pick<ChordGroup, "start" | "end">[],
  geometry: { cx: number; cy: number; inner: number; outer: number },
  x: number,
  y: number,
  slack = 6,
): number | null {
  const r = Math.hypot(x - geometry.cx, y - geometry.cy);
  if (r < geometry.inner - slack || r > geometry.outer + slack) return null;
  const a = normAngle(Math.atan2(x - geometry.cx, geometry.cy - y));
  for (let i = 0; i < groups.length; i++) {
    const g = groups[i];
    if (g.end - g.start <= 1e-6) continue;
    // Half the padding either side counts as the group's own.
    if (normAngle(a - g.start + 0.012) <= g.end - g.start + 0.024) return i;
  }
  return null;
}

/* ——— Labels round the rim ——— */

export type RimLabelRequest = {
  id: string;
  /** The arc's middle. */
  angle: number;
  width: number;
  height: number;
  /** Higher places first and wins; ≤ 0 is never shown. */
  priority: number;
};
export type RimLabel = { id: string; visible: boolean; left: number; top: number; angle: number };

/** A label box beside the rim at `angle`: it leans away from the circle (right of the anchor on
 * the right, above it at the top, and so on), so it never reaches back over the ring. */
export function rimBox(
  angle: number,
  size: { width: number; height: number },
  ring: { cx: number; cy: number; radius: number },
): Rect {
  const at = polar(ring.cx, ring.cy, ring.radius, angle);
  const fx = (1 - clamp(Math.sin(angle) * 1.6, -1, 1)) / 2;
  const fy = (1 + clamp(Math.cos(angle) * 1.6, -1, 1)) / 2;
  const left = at.x - size.width * fx,
    top = at.y - size.height * fy;
  return { left, top, right: left + size.width, bottom: top + size.height };
}

/** How far a box reaches inside the circle of `radius` (0 when it stays outside). */
function intrusion(box: Rect, cx: number, cy: number, radius: number) {
  const nx = clamp(cx, box.left, box.right),
    ny = clamp(cy, box.top, box.bottom);
  return Math.max(0, radius - Math.hypot(nx - cx, ny - cy));
}

/**
 * Labels round the rim, horizontal, placed in priority order: each sits at its arc's middle if it
 * can, else slides a little along the rim (up to `maxShift` radians) to clear the labels already
 * placed; one that still collides, leaves `bounds` or reaches back over the ring is hidden.
 */
export function placeRimLabels(
  requests: readonly RimLabelRequest[],
  {
    cx,
    cy,
    radius,
    bounds,
    gap = 3,
    maxShift = 0.22,
    clearance = 4,
  }: {
    cx: number;
    cy: number;
    /** Where labels start: just past the ring's outer edge. */
    radius: number;
    bounds: Rect;
    gap?: number;
    maxShift?: number;
    /** Px a label may reach back inside `radius` (the gap between it and the ring). */
    clearance?: number;
  },
): RimLabel[] {
  const ring = { cx, cy, radius };
  const result: RimLabel[] = requests.map((r) => {
    const box = rimBox(r.angle, r, ring);
    return { id: r.id, visible: false, left: box.left, top: box.top, angle: r.angle };
  });
  const order = requests
    .map((_, i) => i)
    .filter((i) => requests[i].priority > 0)
    .sort((a, b) => requests[b].priority - requests[a].priority || a - b);
  const placed: Rect[] = [];
  const step = 0.02;
  for (const i of order) {
    const r = requests[i];
    for (let k = 0; k <= Math.ceil(maxShift / step) * 2; k++) {
      const shift = (k % 2 ? 1 : -1) * Math.ceil(k / 2) * step;
      const angle = r.angle + shift;
      const box = rimBox(angle, r, ring);
      if (
        box.left < bounds.left ||
        box.right > bounds.right ||
        box.top < bounds.top ||
        box.bottom > bounds.bottom
      )
        continue;
      if (intrusion(box, cx, cy, radius) > clearance) continue;
      if (placed.some((p) => overlaps(box, p, gap))) continue;
      placed.push(box);
      result[i] = { id: r.id, visible: true, left: settle(box.left), top: settle(box.top), angle };
      break;
    }
  }
  return result;
}

/* ——— The tooltip ——— */

/**
 * Where the tooltip goes: out past the rim, beside the circle, or in a corner; whichever covers
 * least of the circle and of the boxes to keep clear (the labels and ends in focus), then lies
 * nearest the focus. Returns its top-left.
 */
export function placeChordTip(
  size: { width: number; height: number },
  ring: { cx: number; cy: number; outer: number },
  angle: number,
  bounds: Rect,
  avoid: readonly Rect[] = [],
  gap = 12,
): { left: number; top: number } {
  const { width: w, height: h } = size;
  const { cx, cy, outer } = ring;
  const at = polar(cx, cy, outer + gap, angle);
  const fit = (left: number, top: number) => ({
    left: clamp(left, bounds.left, Math.max(bounds.left, bounds.right - w)),
    top: clamp(top, bounds.top, Math.max(bounds.top, bounds.bottom - h)),
  });
  const along = (d: number, extent: number) => (d > 0.38 ? 0 : d < -0.38 ? -extent : -extent / 2);
  const right = Math.sin(angle) >= 0;
  const candidates = [
    fit(at.x + along(Math.sin(angle), w), at.y + along(-Math.cos(angle), h)),
    fit(right ? cx + outer + gap : cx - outer - gap - w, at.y - h / 2),
    fit(right ? bounds.right - w : bounds.left, bounds.top),
    fit(right ? bounds.right - w : bounds.left, bounds.bottom - h),
    fit(right ? bounds.left : bounds.right - w, bounds.top),
    fit(right ? bounds.left : bounds.right - w, bounds.bottom - h),
  ];
  let best = candidates[0],
    score = Infinity;
  candidates.forEach((c, i) => {
    const box = { left: c.left, top: c.top, right: c.left + w, bottom: c.top + h };
    const cover = intrusion(box, cx, cy, outer + 2);
    const blocked = avoid.reduce(
      (s, a) =>
        s +
        Math.max(0, Math.min(box.right, a.right) - Math.max(box.left, a.left)) *
          Math.max(0, Math.min(box.bottom, a.bottom) - Math.max(box.top, a.top)),
      0,
    );
    const near = Math.hypot(
      clamp(at.x, box.left, box.right) - at.x,
      clamp(at.y, box.top, box.bottom) - at.y,
    );
    const value = cover * 60 + blocked * 2 + near + i * 0.01;
    if (value < score) {
      score = value;
      best = c;
    }
  });
  return { left: settle(best.left), top: settle(best.top) };
}

/* ——— Keyboard ——— */

/** The chords touching group `g`, in the order their ends sit along its arc. */
export function groupChords(layout: Pick<ChordLayout, "chords">, g: number): number[] {
  const at = (c: Chord) =>
    c.source.group === g && c.target.group === g
      ? c.source.start
      : c.source.group === g
        ? c.source.start
        : c.target.start;
  return layout.chords
    .filter((c) => c.source.group === g || c.target.group === g)
    .sort((a, b) => at(a) - at(b) || a.index - b.index)
    .map((c) => c.index);
}

/**
 * Arrow keys on a chord diagram. Items are the groups (0 … n−1), then the chords (n …). Left and
 * Right go round the groups (from a chord, to its home group's neighbour); Up and Down step
 * through the home group's chords in order along its arc, and back to the group itself at either
 * end. `home` is the group a chord was reached from.
 */
export function chordStep(
  layout: Pick<ChordLayout, "groups" | "chords">,
  active: number | null,
  key: string,
  home: number | null,
): number | null {
  const n = layout.groups.length;
  const shown = layout.groups.filter((g) => g.end - g.start > 1e-6).map((g) => g.index);
  if (!shown.length) return null;
  const chordOf = (index: number) => layout.chords[index - n];
  const homeOf = (index: number | null): number => {
    if (index === null) return shown[0];
    if (index < n) return index;
    const c = chordOf(index);
    if (!c) return shown[0];
    return home !== null && (c.source.group === home || c.target.group === home)
      ? home
      : c.source.group;
  };
  if (key === "ArrowRight" || key === "ArrowLeft") {
    if (active === null) return key === "ArrowRight" ? shown[0] : shown[shown.length - 1];
    const g = homeOf(active);
    const at = Math.max(0, shown.indexOf(g));
    const step = key === "ArrowRight" ? 1 : -1;
    return shown[(at + step + shown.length) % shown.length];
  }
  if (key === "ArrowDown" || key === "ArrowUp") {
    const g = homeOf(active);
    const list = groupChords(layout, g).map((c) => c + n);
    if (!list.length) return g;
    // The group itself sits before its first chord and after its last.
    const ring = [g, ...list];
    const at = active === null ? 0 : Math.max(0, ring.indexOf(active));
    const step = key === "ArrowDown" ? 1 : -1;
    return ring[(at + step + ring.length) % ring.length];
  }
  if (key === "Home") return shown[0];
  if (key === "End") return shown[shown.length - 1];
  return active;
}
