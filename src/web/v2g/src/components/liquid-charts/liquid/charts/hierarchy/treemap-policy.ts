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
import type { Density } from "@/components/liquid-charts/liquid/core/style";
import { tileLabelFit, type Box } from "./treemap-layout";

/** Shared native presentation policy. Explicit levels always take precedence. */
export function resolveTreemapLevels({
  width,
  density,
  levels,
}: {
  width: number;
  density?: Density;
  levels?: 1 | 2;
}): 1 | 2 {
  return levels ?? (density === "tile" || (width > 0 && width < 480) ? 1 : 2);
}

export const TREEMAP_HEADER = 24;
export function treemapPresentation({
  width,
  density = "standard",
  levels,
  height,
}: {
  width: number;
  density?: Density;
  levels?: 1 | 2;
  height?: number;
}) {
  const compact = density === "tile";
  return {
    compact,
    inView: resolveTreemapLevels({ width, density, levels }),
    plotHeight: height ?? (compact ? 168 : density === "hero" ? 440 : 340),
    gap: compact ? 3 : 4,
    groupGap: compact ? 4 : 10,
    header: compact ? 0 : TREEMAP_HEADER,
    inset: compact ? 4 : 6,
  };
}

export function treemapTankPolicy(index: number, lit = 1) {
  return { lit, level: 0, delay: index * 0.06 };
}
export function treemapPoolPolicy(groupIndex: number, tileIndex: number, compact = false) {
  return {
    radius: compact ? 4 : 5,
    pour: "rise" as const,
    delay: Math.min(0.6, 0.12 + groupIndex * 0.06 + tileIndex * 0.02),
  };
}

export function treemapPoolLabelFrame(
  box: Box,
  target: Box,
  metrics: { name: number; figure: number },
  wanted = true,
) {
  const pad = 8;
  const fit =
    box.width < 44 || box.height < 40
      ? "none"
      : tileLabelFit(box, { ...metrics, nameLine: 16, figureLine: 17 }, pad);
  const settled =
    Math.abs(box.x - target.x) + Math.abs(box.y - target.y) < 3 &&
    Math.abs(box.width - target.width) + Math.abs(box.height - target.height) < 4;
  return {
    fit: wanted && settled ? fit : "none",
    transform: `translate(${Math.round((box.x + pad) * 100) / 100}px, ${Math.round((box.y + pad - 1) * 100) / 100}px)`,
    maxWidth: `${Math.max(0, box.width - pad * 2)}px`,
  };
}

export function treemapHeaderFrame(box: Box, metrics: { name: number; figure: number }) {
  const room = box.width - (8 + 7 + metrics.name + 7 + metrics.figure + 12);
  return {
    compact: room < 0,
    transform: `translate(${Math.round(box.x * 100) / 100}px, ${Math.round((box.y - TREEMAP_HEADER) * 100) / 100}px)`,
    width: `${Math.max(0, box.width)}px`,
    height: `${TREEMAP_HEADER}px`,
  };
}
