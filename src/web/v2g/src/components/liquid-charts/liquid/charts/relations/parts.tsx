"use client";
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

import { formatValue, type ValueFormat } from "@/components/liquid-charts/liquid/core/format";
import type { SkeletonShape } from "@/components/liquid-charts/liquid/core/states";
import type { ChartConfig } from "@/components/liquid-charts/liquid/core/colour";
import { moveTooltip } from "@/components/liquid-charts/liquid/core/tooltip";
import { useEffect, useState, type RefObject } from "react";

/** How a chart in this family sets its numbers. */
export type RelationsFormat = ValueFormat;

/** A value as plain text, for aria labels and data tables. */
export const plainValue = (value: number, format: RelationsFormat) => formatValue(value, format);
/** A share as plain text ("12.5%"). */
export const plainShare = (share: number, decimals = 1) =>
  formatValue(share, { kind: "percent", decimals });

/** A key's name: its config label when that is text, else the given name, else the key. */
export function nameFor(config: ChartConfig, key: string, name?: string): string {
  const label = config[key]?.label;
  return typeof label === "string" || typeof label === "number" ? String(label) : (name ?? key);
}

/**
 * A key's colour: its own config entry, or (when the config has none for it) the config's colours
 * in order, so nothing that carries data is drawn grey. `order` is its index among its peers.
 */
export function colourFor(
  config: ChartConfig,
  key: string,
  order: number,
  theme: "dark" | "light",
) {
  const pick = (c?: { light?: readonly string[]; dark?: readonly string[] }) =>
    c?.[theme]?.[0] ?? c?.[theme === "dark" ? "light" : "dark"]?.[0];
  const mine = pick(config[key]?.colors);
  if (mine) return mine;
  const palette = Object.values(config)
    .map((entry) => pick(entry.colors))
    .filter((c): c is string => Boolean(c));
  return palette.length ? palette[order % palette.length] : "#8f7cff";
}

/** The width of an element, kept current. */
export function useWidth(ref: RefObject<HTMLElement | null>) {
  const [width, setWidth] = useState(0);
  useEffect(() => {
    const element = ref.current;
    if (!element) return;
    const observer = new ResizeObserver(([entry]) => setWidth(Math.round(entry.contentRect.width)));
    observer.observe(element);
    return () => observer.disconnect();
  }, [ref]);
  return width;
}

/** Applies a top-left to a tooltip: it appears in place, then glides between items. */
export function moveTip(tip: HTMLElement, spot: { left: number; top: number }) {
  moveTooltip(tip, spot.left, spot.top);
}

const arcAt = (r: number, a: number) => `${50 + r * Math.sin(a)} ${50 - r * Math.cos(a)}`;
const ellipse = (cx: number, cy: number, rx: number, ry: number) =>
  `M${cx - rx} ${cy}a${rx} ${ry} 0 1 0 ${rx * 2} 0a${rx} ${ry} 0 1 0 ${-rx * 2} 0Z`;

/** The loading skeletons in each chart's own shape, as geometry for the core's `ChartState`: a
 * chord's ring and ribbons, an alluvial's columns and flows, an arc diagram's beads and arcs. */
export const RELATIONS_SKELETON: Record<"chord" | "alluvial" | "arc", SkeletonShape> = {
  chord: {
    contain: true,
    shapes: [
      [0.05, 1.45],
      [1.55, 2.7],
      [2.8, 3.95],
      [4.05, 5.0],
      [5.1, 6.18],
    ].map(([a0, a1]) => {
      const large = a1 - a0 > Math.PI ? 1 : 0;
      return `M${arcAt(46, a0)}A46 46 0 ${large} 1 ${arcAt(46, a1)}L${arcAt(41, a1)}A41 41 0 ${large} 0 ${arcAt(41, a0)}Z`;
    }),
    flows: ["M40 10 Q50 50 80 72 L72 80 Q50 50 22 18 Z M12 60 Q50 50 60 88 L50 89 Q50 50 11 50 Z"],
  },
  alluvial: {
    blocks: [0, 32, 64, 97].flatMap((x, c) =>
      [
        [6, 30],
        [40, 22],
        [66, 28],
      ].map(([y, h], i) => [x, y + ((c * 7 + i * 5) % 9) - 4, 3, h] as const),
    ),
    flows: [
      "M3 8C18 8 18 40 32 40L32 58C18 58 18 30 3 30Z M35 38C50 38 50 66 64 66L64 88C50 88 50 58 35 58Z M67 6C82 6 82 10 97 10L97 34C82 34 82 28 67 28Z",
    ],
  },
  arc: {
    box: [0, 0, 100, 60],
    flows: [
      "M10 46A20 20 0 0 1 50 46L47 46A17 17 0 0 0 13 46Z M30 46A28 26 0 0 1 86 46L83 46A25 23 0 0 0 33 46Z M50 46A9 9 0 0 1 68 46L66 46A7 7 0 0 0 52 46Z",
    ],
    shapes: [10, 20, 30, 40, 50, 59, 68, 77, 86].map((x, i) =>
      ellipse(x, 46, 1.6 + (i % 3) * 0.5, 2.6 + (i % 3) * 0.8),
    ),
  },
};
