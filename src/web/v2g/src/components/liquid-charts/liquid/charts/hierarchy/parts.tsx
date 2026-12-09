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

/* Icons: Solar (alt-arrow-right-linear, alt-arrow-left-linear) by 480 Design, CC BY 4.0,
 * https://www.figma.com/community/file/1166831539721848736 */

import { formatValue, type ValueFormat } from "@/components/liquid-charts/liquid/core/format";
import type { SkeletonShape } from "@/components/liquid-charts/liquid/core/states";
import type { ChartConfig } from "@/components/liquid-charts/liquid/core/colour";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import { TooltipFoot } from "@/components/liquid-charts/liquid/core/tooltip";
import { useEffect, useState, type RefObject } from "react";
import "@/components/liquid-charts/liquid/core/type.css";
import "./hierarchy.css";
import type { TreeNode } from "./tree";

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-hierarchy-");

/** How a chart in this family sets its numbers. */
export type HierarchyFormat = ValueFormat;

/** A value as plain text, for aria labels and data tables. */
export const plainValue = (value: number, format: HierarchyFormat) => formatValue(value, format);
/** A share as plain text ("12.5%"). */
export const plainShare = (share: number, decimals = 1) =>
  formatValue(share, { kind: "percent", decimals });

/** A part's name: its config label when that is text, else its own name. */
export function nameOf(config: ChartConfig, node: Pick<TreeNode, "key" | "name">): string {
  const label = config[node.key]?.label;
  return typeof label === "string" || typeof label === "number" ? String(label) : node.name;
}

/**
 * The family's one chevron (Solar's alt arrow, cropped to the glyph): a trail's separator, a
 * group header's open cue, and the way back out of a sunburst's centre.
 */
export function Chevron({
  direction = "right",
  className,
}: {
  direction?: "left" | "right";
  className?: string;
}) {
  return (
    <svg className={className} width="8" height="12" viewBox="6 3 12 18" aria-hidden="true">
      <path
        d={direction === "right" ? "M9 5L15 12L9 19" : "M15 5L9 12L15 19"}
        fill="none"
        stroke="currentColor"
        strokeLinecap="round"
        strokeLinejoin="round"
        strokeWidth="1.5"
      />
    </svg>
  );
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

/** Where you are in the hierarchy: each level above the one in view is a button back to it. How
 * to open and leave a level is said in the plot's accessible description, not here. */
export function Breadcrumb({
  path,
  onSelect,
  name,
}: {
  /** From the tree's root to the node in view. */
  path: readonly TreeNode[];
  onSelect: (node: TreeNode) => void;
  name: (node: TreeNode) => string;
}) {
  return (
    <nav className={`${styles.crumbs} ${roles.caption}`} aria-label="当前层级">
      <ol>
        {path.map((node, i) => {
          const last = i === path.length - 1;
          return (
            <li key={node.id}>
              {last ? (
                <span translate={node.translate === false ? "no" : undefined} className={styles.crumbHere} aria-current="location">
                  {name(node)}
                </span>
              ) : (
                <button translate={node.translate === false ? "no" : undefined} type="button" className={styles.crumb} onClick={() => onSelect(node)}>
                  {name(node)}
                </button>
              )}
              {!last && <Chevron className={styles.crumbSep} />}
            </li>
          );
        })}
      </ol>
    </nav>
  );
}

/** A tooltip's foot for a part that holds parts: how many, as plain text (none for a leaf). */
export function partsFoot(node: TreeNode) {
  const count = node.children.length;
  return count ? (
    <TooltipFoot>
      {count} {count === 1 ? "part" : "parts"}
    </TooltipFoot>
  ) : undefined;
}

const ellipse = (cx: number, cy: number, rx: number, ry: number) =>
  `M${cx - rx} ${cy}a${rx} ${ry} 0 1 0 ${rx * 2} 0a${rx} ${ry} 0 1 0 ${-rx * 2} 0Z`;

/** The loading skeletons for a treemap or strata (`tiles`), a sankey (`flow`) and a circle pack
 * (`pack`), as geometry for the core's `ChartState`. */
export const BLOCK_SKELETON: Record<"tiles" | "flow" | "pack", SkeletonShape> = {
  tiles: {
    blocks: [
      [0, 0, 46, 62],
      [47, 0, 30, 38],
      [78, 0, 22, 38],
      [47, 39, 53, 23],
      [0, 63, 28, 37],
      [29, 63, 40, 37],
      [70, 63, 30, 37],
    ],
  },
  flow: {
    blocks: [
      [0, 4, 3, 30],
      [0, 38, 3, 26],
      [0, 68, 3, 28],
      [48, 10, 3, 52],
      [48, 66, 3, 24],
      [97, 2, 3, 22],
      [97, 28, 3, 40],
      [97, 72, 3, 24],
    ],
    flows: [
      "M3 20C25 20 25 30 48 30L48 50C25 50 25 52 3 52Z M51 40C74 40 74 46 97 46L97 58C74 58 74 54 51 54Z",
    ],
  },
  pack: {
    shapes: [
      [38, 46, 30],
      [72, 36, 18],
      [74, 72, 16],
      [30, 82, 12],
    ].map(([cx, cy, r]) => ellipse(cx, cy, r * 0.62, r)),
  },
};

/**
 * A top-level part's colour: its own config entry, or (when the config has none for it) the
 * config's colours in order, so a part is never drawn grey. `order` is its index among the
 * top-level parts.
 */
export function familyColour(
  config: ChartConfig,
  family: string,
  order: number,
  theme: "dark" | "light",
) {
  const own = config[family]?.colors;
  const pick = (c?: { light?: readonly string[]; dark?: readonly string[] }) =>
    c?.[theme]?.[0] ?? c?.[theme === "dark" ? "light" : "dark"]?.[0];
  const mine = pick(own);
  if (mine) return mine;
  const palette = Object.values(config)
    .map((entry) => pick(entry.colors))
    .filter((c): c is string => Boolean(c));
  return palette.length ? palette[order % palette.length] : "#8f7cff";
}
