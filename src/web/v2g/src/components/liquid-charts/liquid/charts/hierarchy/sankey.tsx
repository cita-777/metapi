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

import {
  arrived,
  ChartFrame,
  ChartScope,
  ChartState,
  ChartTooltip,
  cssToRgb,
  Figure,
  figureWidth,
  formatValue,
  mutedText,
  resolveStyle,
  textWidth,
  TooltipFoot,
  TYPE,
  useActive,
  useValueLabels,
  ValueLabel,
  type ChartConfig,
  type Density,
  type LabelMode,
  type Rect,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  flowItems,
  flowSlices,
  linkAt,
  linkPoint,
  linkShares,
  sankeyLayout,
  sankeyStep,
  type FlowLink,
  type FlowNode,
  type SankeyAlign,
  type SankeyLinkDatum,
  type SankeyNodeDatum,
} from "./sankey-layout";
import {
  BLOCK_SKELETON,
  familyColour,
  plainShare,
  plainValue,
  useWidth,
  type HierarchyFormat,
} from "./parts";
import {
  useTileMarks,
  type TileFrame,
  type TileMark,
} from "@/components/liquid-charts/liquid/cells-material/tile-marks";
import { useEffect, useMemo, useRef, type CSSProperties, type ReactNode } from "react";
import { bandPath, useLiquidBands, type LiquidBand } from "@/components/liquid-charts/liquid/bands";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { moveTip, placeBeside } from "./place";
import "./hierarchy.css";

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-hierarchy-");

export type SankeyProps = {
  /** The stages and outcomes. Each node's key names its colour and label in `config`. */
  nodes: readonly SankeyNodeDatum[];
  /** How much flows from one node to the next. */
  links: readonly SankeyLinkDatum[];
  config: ChartConfig;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** How nodes settle into columns: `justify` (sinks to the right edge, the default), `left`,
   * `right` or `center`. */
  align?: SankeyAlign;
  nodeWidth?: number;
  nodePadding?: number;
  /** The node or link in focus: nodes first (by column, top to bottom), then links. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** Node labels: `auto`/`all` every one that fits, `ends` the first and last columns, `none`. */
  labels?: LabelMode;
  /** The flow's value on the link in focus (default true). */
  linkLabels?: boolean;
  /** What colours the flows: `outcome` (the default) splits every link by where its units end up,
   * so each path keeps its outcome's colour all the way; `source` or `target` colour each link by
   * one of its ends. */
  colourBy?: "outcome" | "source" | "target";
  tooltip?: boolean;
  format?: HierarchyFormat;
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  /** One sentence for the node or link in focus, read aloud. */
  describe?: (item: { node?: FlowNode; link?: FlowLink }) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.49, 1];
const LABEL_GAP = 8;
type Item = { node: FlowNode; link?: undefined } | { link: FlowLink; node?: undefined };

/**
 * A sankey of liquid flows between thin glass nodes: each node a glass capsule as tall as what
 * passes through it, each link liquid as wide as its flow. By default flows are coloured by
 * outcome: every link is split by where its units end up, so a path keeps one colour all the way
 * to its outcome (green to Paid, red to Churned). Hover or step to a node to light its flows (an
 * outcome lights every path that ends there), the rest goes graphite; a link shows its flow and its
 * share of the source. Labels sit outside the nodes and never collide. Arrow keys: Up and Down
 * within a column or among sibling links, Right and Left along the flow. Without WebGL the same
 * flows draw flat.
 */
export function Sankey({
  nodes: nodeData,
  links: linkData,
  config,
  theme: themeProp,
  height,
  density = "standard",
  align = "justify",
  nodeWidth,
  nodePadding,
  active: activeProp,
  onActiveChange,
  labels = "auto",
  linkLabels = true,
  colourBy = "outcome",
  tooltip = true,
  format = { kind: "number" },
  material,
  loading = false,
  empty = false,
  error = false,
  replay = 0,
  label,
  describe,
  className,
}: SankeyProps) {
  const theme = usePageTheme(themeProp);
  const compactDensity = density === "tile";
  const plotHeight = height ?? (compactDensity ? 180 : density === "hero" ? 440 : 340);
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const narrow = width > 0 && width < 560;
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);

  /* ——— Names and colours ——— */
  const nameOfKey = (key: string) => {
    const label = config[key]?.label;
    const datum = nodeData.find((n) => n.key === key);
    return typeof label === "string" || typeof label === "number"
      ? String(label)
      : (datum?.name ?? key);
  };
  const colours = useMemo(() => {
    const map = new Map<string, { css: string; rgb: Rgb }>();
    nodeData.forEach((n, i) => {
      const css = familyColour(config, n.key, i, theme);
      map.set(n.key, { css, rgb: cssToRgb(css) ?? FALLBACK });
    });
    return map;
  }, [nodeData, config, theme]);
  const colourOf = (key: string) =>
    colours.get(key) ?? { css: "var(--chart-ink-3)", rgb: FALLBACK };

  /* ——— Insets for the outer columns' labels (inside the plot on a narrow card) ——— */
  const labelText = (key: string, value: number) => ({
    name: nameOfKey(key),
    width: textWidth(nameOfKey(key), TYPE.label) + 6 + figureWidth(formatValue(value, format), TYPE.figure) + 4,
  });
  const probe = useMemo(
    () =>
      sankeyLayout(nodeData, linkData, {
        width: 1000,
        height: 600,
        align,
        nodeWidth: nodeWidth ?? 8,
        nodePadding: nodePadding ?? 18,
      }),
    [nodeData, linkData, align, nodeWidth, nodePadding],
  );
  const firstColumn = probe.nodes.filter((n) => n.column === 0);
  const lastColumn = probe.nodes.filter((n) => n.column === probe.columns - 1);
  const widest = (list: FlowNode[]) =>
    list.reduce((w, n) => Math.max(w, labelText(n.key, n.value).width), 0);
  const outside = !narrow && !compactDensity && labels !== "none";
  const insets = {
    left: outside ? Math.min(width * 0.24, widest(firstColumn) + LABEL_GAP + 4) : 2,
    right: outside ? Math.min(width * 0.24, widest(lastColumn) + LABEL_GAP + 4) : 2,
    top: 6,
    bottom: 6,
  };

  const layoutAt = (w: number, h: number) => {
    const result = sankeyLayout(nodeData, linkData, {
      width: Math.max(0, w - insets.left - insets.right),
      height: Math.max(0, h - insets.top - insets.bottom),
      align,
      nodeWidth: nodeWidth ?? 8,
      nodePadding: nodePadding ?? (compactDensity ? 10 : narrow ? 12 : 18),
    });
    const shift = (n: FlowNode): FlowNode => ({
      ...n,
      x0: n.x0 + insets.left,
      x1: n.x1 + insets.left,
      y0: n.y0 + insets.top,
      y1: n.y1 + insets.top,
    });
    const shifted = result.nodes.map(shift);
    return {
      ...result,
      nodes: shifted,
      links: result.links.map((l) => ({
        ...l,
        x0: shifted[l.source].x1,
        x1: shifted[l.target].x0,
        y0: l.y0 + insets.top,
        y1: l.y1 + insets.top,
      })),
    };
  };
  const laid = layoutAt(width, plotHeight);
  const flow = flowItems(laid);
  const items: Item[] = flow.map((it) =>
    it.node !== undefined ? { node: laid.nodes[it.node] } : { link: laid.links[it.link] },
  );
  const nothing = empty || (!loading && !error && !laid.links.length && width > 0);
  const status = loading ? "loading" : error || laid.error ? "error" : nothing ? "empty" : null;
  const total = laid.nodes.filter((n) => !n.incoming.length).reduce((s, n) => s + n.value, 0);

  const style = resolveStyle({
    geometry: "layout",
    marks: ["node", "flow"],
    measure: "flow",
    markCount: laid.nodes.length,
    smallestMark: laid.nodes.length
      ? Math.min(...laid.nodes.map((n) => Math.max(n.y1 - n.y0, n.x1 - n.x0)))
      : undefined,
    density,
    material,
  });
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    for (const warning of style.warnings) console.warn(`[Sankey] ${warning.message}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [style.warnings.map((w) => w.rule).join()]);

  /* ——— Focus: a node lights its flows (an outcome, every path ending there), a link itself ——— */
  const focus = active !== null ? (items[active] ?? null) : null;
  const slices = flowSlices(laid, colourBy);
  const outcomeFocus =
    colourBy === "outcome" && focus?.node && !focus.node.outgoing.length ? focus.node.index : null;
  const sliceLit = (slice: { link: number; outcome: number | null }) => {
    if (!focus) return true;
    if (focus.link) return slice.link === focus.link.index;
    if (outcomeFocus !== null) return slice.outcome === outcomeFocus;
    const l = laid.links[slice.link];
    return l.source === focus.node.index || l.target === focus.node.index;
  };
  const litLinks = new Set<number>();
  const litNodes = new Set<number>();
  if (focus?.node) litNodes.add(focus.node.index);
  for (const slice of slices)
    if (focus && sliceLit(slice)) {
      litLinks.add(slice.link);
      litNodes.add(laid.links[slice.link].source);
      litNodes.add(laid.links[slice.link].target);
    }

  function nodeMarks(w: number, h: number): TileMark[] {
    if (status) return [];
    const now = layoutAt(w, h);
    return now.nodes.map((n) => ({
      key: n.key,
      x: n.x0,
      y: n.y0,
      width: n.x1 - n.x0,
      height: Math.max(1, n.y1 - n.y0),
      tint: colourOf(n.key).rgb,
      lit: !focus || litNodes.has(n.index) ? 1 : 0,
      delay: n.column * 0.2,
    }));
  }
  /** The flows as liquid bands: one per slice, keyed by the nodes it joins and its outcome so a
   * slice keeps its springs when the data changes. Flows meet the nodes' faces exactly. */
  function flowBands(w: number, h: number): LiquidBand[] {
    if (status) return [];
    const now = layoutAt(w, h);
    return flowSlices(now, colourBy).map((slice) => {
      const l = now.links[slice.link];
      const s = now.nodes[l.source],
        t = now.nodes[l.target];
      const lit = sliceLit(slice);
      return {
        key: `${s.key}>${t.key}${slice.outcome === null ? "" : `>${now.nodes[slice.outcome].key}`}`,
        x0: slice.x0,
        x1: slice.x1,
        top: slice.top,
        bottom: slice.bottom,
        colour: colourOf(now.nodes[slice.colour].key).rgb,
        lit: lit ? 1 : 0,
        focus: focus && lit ? 1 : 0,
        pour: "along" as const,
        delay: 0.15 + s.column * 0.22,
      };
    });
  }

  /* ——— Labels and the tooltip ride the nodes ——— */
  function onFrame(frames: TileFrame[], w: number, h: number) {
    const byKey = new Map(frames.map((f) => [f.key, f]));
    const now = layoutAt(w, h);
    const last = now.columns - 1;
    const obstacles: Rect[] = frames.map((f) => ({
      left: f.box.x - 2,
      top: f.box.y,
      right: f.box.x + f.box.width + 2,
      bottom: f.box.y + f.box.height,
    }));
    const requests = [
      ...now.nodes.map((n) => {
        const f = byKey.get(n.key);
        const isActive = focus?.node?.key === n.key;
        const box = f?.box ?? { x: n.x0, y: n.y0, width: n.x1 - n.x0, height: n.y1 - n.y0 };
        // Outer columns label outward, into their insets; on a narrow card they face inward, and
        // middle columns label to the right, over the flow.
        const left = n.column === 0 ? outside : n.column === last ? !outside : false;
        const shownMode =
          labels === "none"
            ? isActive
            : labels === "ends"
              ? n.column === 0 || n.column === last || isActive
              : true;
        const lit = !focus || litNodes.has(n.index);
        return {
          id: `n-${n.key}`,
          x: left ? box.x : box.x + box.width,
          y: box.y + box.height / 2,
          side: (left ? "left" : "right") as "left" | "right",
          offset: LABEL_GAP,
          flip: false,
          priority:
            shownMode && arrived(f?.fill ?? 0)
              ? isActive
                ? Infinity
                : (lit ? 2e15 : 1e15) + n.value
              : 0,
          lifted: isActive,
        };
      }),
      ...now.links.map((l) => {
        const at = linkPoint(l, 0.5);
        const isActive = focus?.link?.index === l.index;
        return {
          id: `l-${l.index}`,
          x: at.x,
          y: at.y,
          side: "center" as const,
          // Values ride only the link in focus: text over liquid elsewhere would cloud it.
          priority: linkLabels && isActive ? Infinity : 0,
          lifted: isActive,
        };
      }),
    ];
    valueLabels.place(requests, {
      bounds: { left: 0, top: 0, right: w, bottom: h },
      obstacles: focus ? obstacles : obstacles,
    });

    if (tip.current && focus) {
      let mark: { x: number; y: number; width: number; height: number };
      if (focus.node) {
        const f = byKey.get(focus.node.key);
        const n = now.nodes[focus.node.index];
        mark = f?.box ?? { x: n.x0, y: n.y0, width: n.x1 - n.x0, height: n.y1 - n.y0 };
        // Clear of the node's own label too.
        mark = { x: mark.x - 4, y: mark.y, width: mark.width + 8, height: mark.height };
      } else {
        // The whole ribbon and both its nodes (with the target's label), so the card sits above
        // or below the flow rather than over either end.
        const l = now.links[focus.link!.index];
        const s = now.nodes[l.source],
          t = now.nodes[l.target];
        const top = Math.min(l.y0, l.y1) - l.width / 2,
          bottom = Math.max(l.y0, l.y1) + l.width / 2;
        mark = {
          x: s.x0,
          y: Math.min(top, s.y0, t.y0),
          width: t.x1 + (t.column === now.columns - 1 && outside ? insets.right : 0) - s.x0,
          height: Math.max(bottom, s.y1, t.y1) - Math.min(top, s.y0, t.y0),
        };
      }
      moveTip(
        tip.current,
        placeBeside({ width: tip.current.offsetWidth, height: tip.current.offsetHeight }, mark, {
          x: 4,
          y: 4,
          width: w - 8,
          height: h - 8,
        }),
      );
    }
  }

  const { box, canvas, svg } = useTileMarks({
    theme,
    replay,
    material: style.materials.node === "flat" ? "flat" : "glass",
    layout: nodeMarks,
    onFrame,
  });
  const {
    available: liquidAvailable,
    box: liquidBox,
    canvas: liquidCanvas,
  } = useLiquidBands({ theme, replay, layout: flowBands });

  /** The node or link under a point, as an item index. */
  function pick(x: number, y: number): number | null {
    const now = laid;
    for (const n of now.nodes)
      if (x >= n.x0 - 4 && x <= n.x1 + 4 && y >= n.y0 - 2 && y <= n.y1 + 2)
        return flow.findIndex((it) => it.node === n.index);
    const l = linkAt(now.links, x, y, 1.5);
    return l === null ? null : flow.findIndex((it) => it.link === l);
  }

  /* ——— Words ——— */
  const nodeName = (n: FlowNode) => nameOfKey(n.key);
  const linkName = (l: FlowLink) =>
    `${nodeName(laid.nodes[l.source])} → ${nodeName(laid.nodes[l.target])}`;
  const speak = (item: Item) => {
    if (describe) return describe(item);
    if (item.node) {
      const n = item.node;
      const parts = [
        n.inflow ? `${plainValue(n.inflow, format)} in` : "",
        n.outflow ? `${plainValue(n.outflow, format)} out` : "",
      ].filter(Boolean);
      const stop =
        n.inflow > n.outflow && n.outflow > 0
          ? `, ${plainValue(n.inflow - n.outflow, format)} stop here`
          : "";
      return `${nodeName(n)}: ${parts.join(", ")}${stop}; ${plainShare(total ? n.value / total : 0)} of the total.`;
    }
    const l = item.link;
    const shares = linkShares(l, laid.nodes);
    return `${linkName(l)}: ${plainValue(l.value, format)}, ${plainShare(shares.ofSource)} of ${nodeName(laid.nodes[l.source])}, ${plainShare(shares.ofTarget)} of ${nodeName(laid.nodes[l.target])}.`;
  };

  let rows: TooltipRow[] = [];
  let title: ReactNode = null;
  let foot: ReactNode = null;
  if (focus?.node) {
    const n = focus.node;
    const c = colourOf(n.key).css;
    title = nodeName(n);
    rows = [
      ...(n.inflow
        ? [
            {
              label: "In",
              color: c,
              value: <Figure value={n.inflow} {...format} className={roles.figureS} />,
            },
          ]
        : []),
      ...(n.outflow
        ? [
            {
              label: "Out",
              color: c,
              muted: Boolean(n.inflow),
              value: (
                <Figure
                  value={n.outflow}
                  {...format}
                  className={`${roles.figureS} ${n.inflow ? mutedText : ""}`}
                />
              ),
            },
          ]
        : []),
      {
        label: "Of total",
        color: "var(--chart-ink-3)",
        muted: true,
        value: (
          <Figure
            value={total ? n.value / total : 0}
            kind="percent"
            decimals={1}
            className={`${roles.figureS} ${mutedText}`}
          />
        ),
      },
    ];
    if (n.inflow > n.outflow && n.outflow > 0)
      foot = (
        <TooltipFoot>
          <Figure value={n.inflow - n.outflow} {...format} /> stop here ·{" "}
          <Figure value={(n.inflow - n.outflow) / n.inflow} kind="percent" decimals={1} />
        </TooltipFoot>
      );
    else if (!n.outflow) foot = <TooltipFoot>Where it ends</TooltipFoot>;
  } else if (focus?.link) {
    const l = focus.link;
    const s = laid.nodes[l.source],
      t = laid.nodes[l.target];
    const shares = linkShares(l, laid.nodes);
    title = (
      <>
        {nodeName(s)} → <span className={styles.tipStrong}>{nodeName(t)}</span>
      </>
    );
    rows = [
      {
        label: "Flow",
        color: colourOf(t.key).css,
        value: <Figure value={l.value} {...format} className={roles.figureS} />,
      },
      {
        label: `Of ${nodeName(s)}`,
        color: colourOf(s.key).css,
        muted: true,
        value: (
          <Figure
            value={shares.ofSource}
            kind="percent"
            decimals={1}
            className={`${roles.figureS} ${mutedText}`}
          />
        ),
      },
      {
        label: `Of ${nodeName(t)}`,
        color: colourOf(t.key).css,
        muted: true,
        value: (
          <Figure
            value={shares.ofTarget}
            kind="percent"
            decimals={1}
            className={`${roles.figureS} ${mutedText}`}
          />
        ),
      },
    ];
  }

  return (
    <ChartScope theme={theme} className={className}>
      <div
        ref={wrap}
        className={styles.chart}
        onKeyDownCapture={(event) => {
          if (status || !items.length) return;
          const key = event.key;
          if (
            key !== "ArrowDown" &&
            key !== "ArrowUp" &&
            key !== "ArrowLeft" &&
            key !== "ArrowRight"
          )
            return;
          event.preventDefault();
          event.stopPropagation();
          setActive(sankeyStep(laid, active, key));
        }}
      >
        <ChartFrame
          credit={<LiquidCredit />}
          theme={theme}
          height={plotHeight}
          insets={{ left: 0, right: 0, top: 0, bottom: 0 }}
          count={status ? 0 : items.length}
          active={status ? null : active}
          onActiveChange={setActive}
          plotRef={box}
          pick={(x, y) => (status ? null : pick(x, y))}
          label={`${label}. Arrow keys: Up and Down within a column, Right and Left along the flow.`}
          describe={(index) => (items[index] ? speak(items[index]) : "")}
          table={{
            caption: label,
            columns: ["From", "To", "Flow", "Of source"],
            rows: laid.links.map((l) => [
              nodeName(laid.nodes[l.source]),
              nodeName(laid.nodes[l.target]),
              plainValue(l.value, format),
              plainShare(linkShares(l, laid.nodes).ofSource),
            ]),
          }}
        >
          <div ref={liquidBox} className={styles.layer}>
            <canvas ref={liquidCanvas} aria-hidden="true" />
          </div>
          {!liquidAvailable && !status && (
            // No WebGL: the same flows, flat.
            <svg className={styles.layer} aria-hidden="true">
              {slices.map((slice) => (
                <path
                  key={slice.key}
                  className={styles.flatFlow}
                  data-lit={sliceLit(slice)}
                  d={bandPath({
                    key: slice.key,
                    x0: slice.x0,
                    x1: slice.x1,
                    top: slice.top,
                    bottom: slice.bottom,
                    colour: [0, 0, 0],
                  })}
                  style={{ "--flow": colourOf(laid.nodes[slice.colour].key).css } as CSSProperties}
                />
              ))}
            </svg>
          )}
          <svg ref={svg} className={styles.layer} aria-hidden="true" />
          <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
          {status === "loading" && <ChartState kind="loading" skeleton={BLOCK_SKELETON.flow} />}
          {status && status !== "loading" && (
            <ChartState
              kind={status}
              message={
                status === "error"
                  ? laid.error
                    ? "These flows loop back on themselves and can’t be drawn"
                    : typeof error === "boolean"
                      ? undefined
                      : error
                  : typeof empty === "boolean"
                    ? undefined
                    : empty
              }
            />
          )}
          {!status &&
            laid.nodes.map((n) => {
              const isActive = focus?.node?.key === n.key;
              return (
                <ValueLabel
                  key={`n-${n.key}`}
                  ref={valueLabels.ref(`n-${n.key}`)}
                  active={isActive}
                >
                  <span
                    className={`${styles.flowLabel} ${roles.lift}`}
                    data-dim={Boolean(focus) && !litNodes.has(n.index)}
                    data-middle={
                      n.column > 0 && n.column < laid.columns - 1
                        ? "true"
                        : outside
                          ? undefined
                          : "true"
                    }
                  >
                    <span className={`${styles.flowName} ${roles.label}`}>{nodeName(n)}</span>
                    <Figure value={n.value} {...format} className={roles.figureS} />
                  </span>
                </ValueLabel>
              );
            })}
          {!status &&
            laid.links.map((l) => (
              <ValueLabel
                key={`l-${l.index}`}
                ref={valueLabels.ref(`l-${l.index}`)}
                active={focus?.link?.index === l.index}
              >
                <span className={`${styles.linkLabel} ${roles.lift}`}>
                  <Figure value={l.value} {...format} className={roles.micro} />
                </span>
              </ValueLabel>
            ))}
          {!status && tooltip && focus && (
            <ChartTooltip ref={tip} title={title} rows={rows} footer={foot ?? undefined} />
          )}
        </ChartFrame>
      </div>
    </ChartScope>
  );
}
