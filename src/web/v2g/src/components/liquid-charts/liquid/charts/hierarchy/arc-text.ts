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
 * Text that curves along an arc: the path for an SVG `textPath`, run clockwise on the upper half
 * and flipped on the lower half so the text always stays upright, and whether a label of a given
 * width fits the arc. Angles are clockwise radians from 12 o'clock. Pure.
 */

import { normAngle, polar } from "@/components/liquid-charts/liquid/core/arc";

/** True when text on an arc centred at `mid` should run counter-clockwise to stay upright. */
export const flipsAt = (mid: number) => {
  const a = normAngle(mid);
  return a > Math.PI / 2 && a < (3 * Math.PI) / 2;
};

/**
 * The path a label follows along an arc from `start` to `end` at the middle of a ring of radius
 * `radius`, for text of `size` px centred on the ring: the baseline sits a little inside the middle
 * on the upper half (glyphs rise outward) and a little outside it on the lower half (glyphs rise
 * inward), so the letters sit centred in the band either way. Use with `startOffset="50%"` and
 * `text-anchor="middle"`.
 */
export function arcTextPath(
  cx: number,
  cy: number,
  radius: number,
  start: number,
  end: number,
  size = 12,
): { d: string; flipped: boolean } {
  const mid = (start + end) / 2;
  const flipped = flipsAt(mid);
  // A label never needs more than half a turn of path; a whole ring would close on itself.
  const half = Math.min(Math.abs(end - start) / 2, Math.PI / 2 - 0.01);
  const r = Math.max(1, radius + (flipped ? 1 : -1) * size * 0.34);
  const a = polar(cx, cy, r, flipped ? mid + half : mid - half);
  const b = polar(cx, cy, r, flipped ? mid - half : mid + half);
  const large = 0;
  const f = (v: number) => Math.round(v * 100) / 100;
  return {
    d: `M${f(a.x)} ${f(a.y)}A${f(r)} ${f(r)} 0 ${large} ${flipped ? 0 : 1} ${f(b.x)} ${f(b.y)}`,
    flipped,
  };
}

/** True when text `width` px wide (plus `pad` each side) fits along an arc of `span` radians at
 * `radius`, and the ring (`band` px thick) is tall enough for its `size`. */
export function arcTextFits(
  span: number,
  radius: number,
  width: number,
  { pad = 8, band = Infinity, size = 12 }: { pad?: number; band?: number; size?: number } = {},
) {
  return Math.min(span, Math.PI) * radius >= width + pad * 2 && band >= size + 4;
}
