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
import { LIFT, placeLabels, type Rect, type LabelSide } from "@/components/liquid-charts/liquid/core";
import { labelSide, textWidth, TYPE, type Value } from "./layout";
import type { LineFrame, LinePoint } from "./line-marks";

/** The native chart's focus state. A reading can be active without a series focus. */
export function lineFocusState({
  visible,
  active,
  focusedSeries,
  pointerSeries,
  highlight,
}: {
  visible: readonly string[];
  active: number | null;
  focusedSeries?: string | null;
  pointerSeries: string | null;
  highlight?: string | null;
}) {
  const multi = visible.length > 1;
  const focusKey = !multi
    ? null
    : focusedSeries !== undefined
      ? focusedSeries && visible.includes(focusedSeries)
        ? focusedSeries
        : null
      : active === null
        ? null
        : pointerSeries && visible.includes(pointerSeries)
          ? pointerSeries
          : null;
  const resting = highlight && visible.includes(highlight) ? highlight : null;
  const lead = focusKey ?? resting ?? visible[0];
  const litOf = (key: string) => {
    const focus = focusKey ?? (multi ? resting : null);
    return focus === null ? 1 : key === focus ? 1 : 0;
  };
  return { focusKey, resting, lead, litOf };
}

export const lineStrokeWidth = (stroke: number, focused: boolean) =>
  focused ? stroke + 0.5 : stroke;

export const linePointInside = (plot: Rect, x: number, zoomed: boolean) =>
  !zoomed || (x >= plot.left - 1 && x <= plot.right + 1);

/** Current native geometry for annotations, including the all-gap x fallback. */
export function lineFrameFocus({
  frame,
  visible,
  lead,
  active,
  fallbackX,
  focusPointKey = lead,
}: {
  frame: LineFrame;
  visible: readonly string[];
  lead: string;
  active: number | null;
  fallbackX: number | null;
  focusPointKey?: string;
}) {
  const byKey = new Map(frame.lines.map((line) => [line.key, line]));
  const leadPoint = active === null ? undefined : byKey.get(focusPointKey)?.points[active];
  const x =
    active === null
      ? null
      : (visible.map((key) => byKey.get(key)?.points[active]?.x).find((x) => x !== undefined) ??
        fallbackX);
  const points: { key: string; x: number; y: number }[] = [];
  if (active !== null)
    for (const key of visible) {
      const point = byKey.get(key)?.points[active];
      if (point && point.y !== null) points.push({ key, x: point.x, y: point.y });
    }
  return { byKey, leadPoint, x, points };
}

/** Unchanged native focus/latest eligibility, including reveal and near-latest takeover. */
export function lineMarkerPlan({
  frame,
  leadPoint,
  lead,
  active,
  series,
  burnTip,
  focusKey,
  resting,
  tile,
  zoomed,
}: {
  frame: LineFrame;
  leadPoint: LinePoint | undefined;
  lead: string;
  active: number | null;
  series: readonly { key: string; latest: number | null; lit: number }[];
  burnTip: boolean;
  focusKey: string | null;
  resting: string | null;
  tile: boolean;
  zoomed: boolean;
}) {
  const inside = (x: number) => linePointInside(frame.plot, x, zoomed);
  const byKey = new Map(frame.lines.map((line) => [line.key, line]));
  return {
    focus: {
      point: leadPoint,
      visible: active !== null && !tile && !!leadPoint && inside(leadPoint.x),
    },
    latest: series.map(({ key, latest, lit }) => {
      const point = latest === null ? undefined : byKey.get(key)?.points[latest];
      const eligible =
        burnTip &&
        lit > 0.5 &&
        (series.length <= 3 || key === focusKey || key === resting) &&
        !(key === lead && leadPoint && point && Math.abs(leadPoint.x - point.x) < 18);
      return {
        key,
        point,
        visible: eligible && !!point && point.x <= frame.reveal + 1 && inside(point.x),
      };
    }),
  };
}

export function lineAnnotationObstacles({
  plot,
  events,
  references,
}: {
  plot: Rect;
  events: readonly { x: number; label: string }[];
  references: readonly { y: number; label: string }[];
}) {
  const obstacles: Rect[] = [];
  for (const event of events) {
    const x = event.x,
      half = textWidth(event.label, TYPE.micro) / 2 + 8;
    obstacles.push({ left: x - half, right: x + half, top: plot.top - 20, bottom: plot.top - 1 });
  }
  for (const reference of references) {
    const y = reference.y,
      widthOf = textWidth(reference.label, TYPE.micro);
    obstacles.push({ left: plot.right - widthOf, right: plot.right, top: y - 18, bottom: y });
  }
  return obstacles;
}

export function lineValueLabelIndices(
  priorities: readonly number[],
  active: number | null,
  tooltip: boolean,
) {
  const candidates = priorities.map((p, i) => (p > 0 ? i : -1)).filter((i) => i >= 0);
  return [...new Set([...candidates, ...(active !== null && !tooltip ? [active] : [])])];
}

/** The native Line value-label requests, bounds, line obstacles and side retry.
 * Measurement is supplied by the caller; placement still uses the shared core solver. */
export function lineValueLabelPlacement({
  frame,
  lead,
  values,
  priorities: basePriorities,
  active,
  tooltip,
  endLabels,
  width,
  zoomed,
  obstacles,
  measure,
  id = (index) => `v${index}`,
  top = 0,
}: {
  frame: LineFrame;
  lead: string;
  values: readonly Value[];
  priorities: readonly number[];
  active: number | null;
  tooltip: boolean;
  endLabels: boolean;
  width: number;
  zoomed: boolean;
  obstacles: readonly Rect[];
  measure: (id: string) => { width: number; height: number };
  id?: (index: number) => string;
  /** Coordinate origin when an embedding source is translated. Native charts use 0. */
  top?: number;
}) {
  const { plot, reveal } = frame;
  const leadDrawn = frame.lines.find((line) => line.key === lead);
  const priorities = basePriorities.map((p, i) => (!tooltip && i === active ? Infinity : p));
  const along: Rect[] = [];
  for (const drawn of frame.lines) {
    const points = drawn.points;
    points.forEach((point, i) => {
      if (point.y === null) return;
      along.push({ left: point.x - 2, right: point.x + 2, top: point.y - 2, bottom: point.y + 2 });
      const next = points[i + 1];
      if (next && next.y !== null) {
        const mx = (point.x + next.x) / 2,
          my = (point.y + next.y) / 2;
        along.push({ left: mx - 2, right: mx + 2, top: my - 2, bottom: my + 2 });
      }
    });
  }
  const requests = lineValueLabelIndices(basePriorities, active, tooltip).map((i) => {
    const point = leadDrawn?.points[i];
    const hide =
      !point ||
      point.y === null ||
      point.x > reveal ||
      !linePointInside(plot, point.x, zoomed) ||
      (tooltip && i === active);
    return {
      id: id(i),
      x: point?.x ?? 0,
      y: point?.y ?? 0,
      side: labelSide(values, i) as LabelSide,
      offset: 9,
      flip: true,
      priority: hide ? 0 : priorities[i],
      lifted: i === active,
    };
  });
  const options = {
    bounds: {
      left: plot.left - 4,
      top,
      right: endLabels ? plot.right + 6 : width,
      bottom: plot.bottom,
    },
    obstacles: [...obstacles, ...along],
  };
  const sized = requests.map((r) => {
    const size = measure(r.id),
      k = r.lifted ? LIFT : 1;
    return { ...r, width: size.width * k, height: size.height * k };
  });
  const first = placeLabels(sized, options);
  const taken = first.flatMap((spot, k) =>
    spot.visible
      ? [
          {
            left: spot.left,
            top: spot.top,
            right: spot.left + sized[k].width,
            bottom: spot.top + sized[k].height,
          },
        ]
      : [],
  );
  const final = requests.map((r, k) => {
    if (first[k].visible || r.priority <= 0) return r;
    for (const side of ["right", "left"] as const) {
      const [spot] = placeLabels([{ ...sized[k], side, flip: false }], {
        ...options,
        obstacles: [...options.obstacles, ...taken],
      });
      if (spot.visible) return { ...r, side, flip: false };
    }
    return r;
  });
  return { requests: final, options };
}

export function lineTooltipPlacement({
  plot,
  width,
  x,
  ys,
  endLabels,
}: {
  plot: Rect;
  width: number;
  x: number;
  ys: readonly number[];
  endLabels: boolean;
}) {
  const anchor: Rect = ys.length
    ? { left: x - 8, right: x + 8, top: Math.min(...ys) - 8, bottom: Math.max(...ys) + 8 }
    : { left: x - 8, right: x + 8, top: plot.top, bottom: plot.top + 16 };
  return {
    anchor,
    bounds: {
      left: 4,
      top: 4,
      right: endLabels ? plot.right + 10 : width - 4,
      bottom: plot.bottom,
    },
  };
}
