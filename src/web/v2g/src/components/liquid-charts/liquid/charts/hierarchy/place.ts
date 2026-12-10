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
import { moveTooltip } from "@/components/liquid-charts/liquid/core/tooltip";
import { clamp } from "@/components/liquid-charts/liquid/core/geometry";
/**
 * Where a tooltip goes beside a mark that may be large (a treemap tile, a packed circle, a sankey
 * node): right of it, else left, else below, else above, inside the plot; when none of those fits
 * clear of the mark, the spot that covers least of it. Pure.
 */

export type Spot = { left: number; top: number };
type Rect = { x: number; y: number; width: number; height: number };

export function placeBeside(
  size: { width: number; height: number },
  mark: Rect,
  bounds: Rect,
  gap = 12,
): Spot {
  const { width: w, height: h } = size;
  const right = mark.x + mark.width,
    bottom = mark.y + mark.height;
  const fit = (left: number, top: number): Spot => ({
    left: clamp(left, bounds.x, Math.max(bounds.x, bounds.x + bounds.width - w)),
    top: clamp(top, bounds.y, Math.max(bounds.y, bounds.y + bounds.height - h)),
  });
  const candidates = [
    fit(right + gap, mark.y - 4),
    fit(mark.x - gap - w, mark.y - 4),
    fit(mark.x + mark.width / 2 - w / 2, bottom + gap),
    fit(mark.x + mark.width / 2 - w / 2, mark.y - gap - h),
    // Inside the mark's corners, for a mark that fills the plot.
    fit(right - w - gap, bottom - h - gap),
    fit(mark.x + gap, bottom - h - gap),
  ];
  const cover = (s: Spot) =>
    Math.max(0, Math.min(s.left + w, right) - Math.max(s.left, mark.x)) *
    Math.max(0, Math.min(s.top + h, bottom) - Math.max(s.top, mark.y));
  let best = candidates[0],
    score = Infinity;
  candidates.forEach((candidate, i) => {
    const value = cover(candidate) * 10 + i;
    if (value < score) {
      score = value;
      best = candidate;
    }
  });
  return { left: Math.round(best.left * 100) / 100, top: Math.round(best.top * 100) / 100 };
}

/** Applies a spot to a tooltip element: it appears in place, then glides between marks. */
export function moveTip(tip: HTMLElement, spot: Spot) {
  moveTooltip(tip, spot.left, spot.top);
}
