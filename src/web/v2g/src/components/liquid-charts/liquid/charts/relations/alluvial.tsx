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

import { useChartWords } from "@/components/liquid-charts/liquid/core/chart-words";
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
  LIFT,
  mutedText,
  resolveStyle,
  textWidth,
  useActive,
  useValueLabels,
  ValueLabel,
  type BarFrame,
  type BarMark,
  type ChartConfig,
  type Density,
  type LabelMode,
  type Rect,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  alluvialLayout,
  alluvialLinkAt,
  alluvialSlices,
  alluvialStep,
  traceOf,
  tracedNodes,
  type AlluvialColourBy,
  type AlluvialLink,
  type AlluvialNode,
  type AlluvialPath,
} from "./alluvial-layout";
import {
  colourFor,
  moveTip,
  nameFor,
  plainShare,
  plainValue,
  RELATIONS_SKELETON,
  useWidth,
  type RelationsFormat,
} from "./parts";
import { useEffect, useMemo, useRef, type CSSProperties, type ReactNode } from "react";
import { bandPath, useLiquidBands, type LiquidBand } from "@/components/liquid-charts/liquid/bands";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./relations.css";
import { CapsuleLayer } from "./layers";

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-relations-");

export type AlluvialProps = {
  /** The stages, in order (quarters, steps, years). */
  stages: readonly string[];
  /** Cohorts and the category each sat in at every stage (null where it was absent). */
  paths: readonly AlluvialPath[];
  /** Category colours and names. */
  config: ChartConfig;
  /** Category order, top to bottom (default: config order, then first appearance). */
  categories?: readonly string[];
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** What colours the flows: `start` (the default) keeps each cohort in the colour of where it
   * began, all the way along; `outcome` in the colour of where it ended up; `source` colours each
   * flow by the category it leaves. Never a blend. */
  colourBy?: AlluvialColourBy;
  nodeWidth?: number;
  nodePadding?: number;
  /** The node or flow in focus: nodes first (by stage, top to bottom), then flows. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** Node labels: `auto` names and values at the first and last stages and values between where
   * they fit, `all` names everywhere they fit, `ends` the first and last stages, `none` only the
   * one in focus. */
  labels?: LabelMode;
  tooltip?: boolean;
  format?: RelationsFormat;
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  /** One sentence for the node or flow in focus, read aloud. */
  describe?: (item: { node?: AlluvialNode; link?: AlluvialLink }) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.49, 1];
const LABEL_GAP = 8;
const STAGE_ROW = 24;
type Item = { node: AlluvialNode; link?: undefined } | { link: AlluvialLink; node?: undefined };

/**
 * An alluvial: categories in ordered stages as thin glass capsules, and what moves between
 * neighbouring stages as liquid bands that pour along. Flows keep the colour of where their cohort
 * started (or ended up). Hover a node or a flow to trace its cohorts through every stage; the rest
 * goes graphite. Stage names sit on top, node labels outside the first and last stages. Arrow keys:
 * Left and Right across stages (same category where it is there), Up and Down within one. Without
 * WebGL the same nodes and flows draw flat.
 */
export function Alluvial({
  stages,
  paths,
  config,
  categories,
  theme: themeProp,
  height,
  density = "standard",
  colourBy = "start",
  nodeWidth,
  nodePadding,
  active: activeProp,
  onActiveChange,
  labels = "auto",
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
}: AlluvialProps) {
  const words = useChartWords();
  const theme = usePageTheme(themeProp);
  const tile = density === "tile";
  const plotHeight = height ?? (tile ? 200 : density === "hero" ? 460 : 360);
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const narrow = width > 0 && width < 560;
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const valueLabels = useValueLabels();
  const tip = useRef<HTMLDivElement>(null);
  const stageEls = useRef<(HTMLSpanElement | null)[]>([]);

  const order = useMemo(() => categories ?? Object.keys(config), [categories, config]);
  const nameOf = (key: string) => nameFor(config, key);
  const colours = useMemo(() => {
    const map = new Map<string, { css: string; rgb: Rgb }>();
    const keys = [
      ...new Set([...order, ...paths.flatMap((p) => p.path.filter((c): c is string => c != null))]),
    ];
    keys.forEach((key, i) => {
      const css = colourFor(config, key, i, theme);
      map.set(key, { css, rgb: cssToRgb(css) ?? FALLBACK });
    });
    return map;
  }, [order, paths, config, theme]);
  const colourOf = (key: string) =>
    colours.get(key) ?? { css: "var(--chart-ink-3)", rgb: FALLBACK };

  /* ——— Insets: stage names on top, the outer stages' labels outside (inside on a narrow card) ——— */
  const nw = nodeWidth ?? (tile ? 6 : 8);
  const probe = useMemo(
    () => alluvialLayout(paths, stages.length, { width: 1000, height: 600, categories: order }),
    [paths, stages.length, order],
  );
  const labelWidth = (n: AlluvialNode) =>
    textWidth(nameOf(n.key), 13) + 6 + figureWidth(formatValue(n.value, format), 14);
  const widest = (stage: number) =>
    probe.nodes.filter((n) => n.stage === stage).reduce((w, n) => Math.max(w, labelWidth(n)), 0);
  const outside = !narrow && !tile && labels !== "none";
  // Room for the outer labels at their lifted size, so the one in focus never drops out.
  const insets = {
    left: outside ? Math.min(width * 0.22, widest(0) * LIFT + LABEL_GAP + 4) : 2,
    right: outside ? Math.min(width * 0.22, widest(stages.length - 1) * LIFT + LABEL_GAP + 4) : 2,
    top: STAGE_ROW,
    bottom: 4,
  };
  const layoutAt = (w: number, h: number) => {
    const result = alluvialLayout(paths, stages.length, {
      width: Math.max(0, w - insets.left - insets.right),
      height: Math.max(0, h - insets.top - insets.bottom),
      nodeWidth: nw,
      nodePadding: nodePadding ?? (tile ? 6 : narrow ? 10 : 14),
      categories: order,
    });
    const dx = insets.left,
      dy = insets.top;
    return {
      ...result,
      stageX: result.stageX.map((x) => x + dx),
      nodes: result.nodes.map((n) => ({
        ...n,
        x0: n.x0 + dx,
        x1: n.x1 + dx,
        y0: n.y0 + dy,
        y1: n.y1 + dy,
      })),
      links: result.links.map((l) => ({
        ...l,
        x0: l.x0 + dx,
        x1: l.x1 + dx,
        sy: [l.sy[0] + dy, l.sy[1] + dy] as const,
        ty: [l.ty[0] + dy, l.ty[1] + dy] as const,
      })),
    };
  };
  const laid = layoutAt(width || 600, plotHeight);
  const n = laid.nodes.length;
  const items: Item[] = [
    ...laid.nodes.map((node) => ({ node })),
    ...laid.links.map((link) => ({ link })),
  ];
  const nothing = empty || (!loading && !error && !laid.links.length && width > 0);
  const status = loading ? "loading" : error ? "error" : nothing ? "empty" : null;

  const style = resolveStyle({
    geometry: "layout",
    marks: ["node", "flow"],
    measure: "flow",
    markCount: laid.nodes.length,
    smallestMark: nw,
    density,
    material,
  });
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    for (const warning of style.warnings) console.warn(`[Alluvial] ${warning.message}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [style.warnings.map((w) => w.rule).join()]);

  /* ——— Focus: a node or a flow traces its cohorts through every stage ——— */
  const focus = active !== null && !status ? (items[active] ?? null) : null;
  const trace = focus
    ? traceOf(laid, focus.node ? { node: focus.node.index } : { link: focus.link!.index })
    : null;
  const traced = trace ? tracedNodes(laid, trace) : null;
  const nodeLit = (i: number) => !traced || (traced.get(i) ?? 0) > 0;

  function nodeMarks(w: number, h: number): BarMark[] {
    if (status) return [];
    const now = layoutAt(w, h);
    return now.nodes.map((node) => ({
      key: node.id,
      cross: (node.x0 + node.x1) / 2,
      base: node.y0,
      thickness: node.x1 - node.x0,
      length: Math.max(1, node.y1 - node.y0),
      direction: "down" as const,
      tint: colourOf(node.key).rgb,
      lit: nodeLit(node.index) ? 1 : 0,
      delay: node.stage * 0.2,
    }));
  }
  const slicesAt = (now: ReturnType<typeof layoutAt>) => alluvialSlices(now, colourBy, trace);
  function flowBands(w: number, h: number): LiquidBand[] {
    if (status) return [];
    const now = layoutAt(w, h);
    return slicesAt(now).map((slice) => {
      const lit = slice.traced !== false;
      const own = focus?.link?.index === slice.link;
      return {
        key: slice.key,
        x0: slice.x0,
        x1: slice.x1,
        top: slice.top,
        bottom: slice.bottom,
        colour: colourOf(slice.colour).rgb,
        lit: lit ? 1 : 0,
        focus: slice.traced ? (focus?.link ? (own ? 1 : 0.4) : 0.55) : 0,
        pour: "along" as const,
        delay: 0.15 + now.links[slice.link].stage * 0.22,
        bloom: narrow ? 0.6 : 1,
      };
    });
  }
  const {
    available: liquidAvailable,
    box: liquidBox,
    canvas: liquidCanvas,
  } = useLiquidBands({ theme, replay, layout: flowBands });
  const flatFlows = style.materials.flow !== "liquid" || !liquidAvailable;

  /* ——— Labels, stage names and the tooltip ride the nodes ——— */
  function onFrame(frames: BarFrame[], w: number, h: number) {
    const byKey = new Map(frames.map((f) => [f.key, f]));
    const now = layoutAt(w, h);
    const last = now.stages - 1;
    const boxOf = (node: AlluvialNode) => {
      const f = byKey.get(node.id);
      const length = f ? f.current : node.y1 - node.y0;
      return {
        left: node.x0,
        right: node.x1,
        top: node.y0,
        bottom: node.y0 + length,
        fill: f?.fill ?? 1,
      };
    };
    const obstacles: Rect[] = now.nodes.map((node) => {
      const b = boxOf(node);
      return { left: b.left - 2, top: b.top, right: b.right + 2, bottom: b.bottom };
    });
    valueLabels.place(
      now.nodes.map((node) => {
        const b = boxOf(node);
        const isActive = focus?.node?.index === node.index;
        const end = node.stage === 0 || node.stage === last;
        const shownMode = labels === "none" || tile ? false : labels === "ends" ? end : true;
        // Outer stages label outward (inward on a narrow card); the rest label to the right.
        const left = node.stage === 0 ? outside : node.stage === last ? !outside : false;
        const lit = nodeLit(node.index);
        return {
          id: node.id,
          x: left ? b.left : b.right,
          y: (b.top + b.bottom) / 2,
          side: (left ? "left" : "right") as "left" | "right",
          offset: LABEL_GAP,
          flip: false,
          // A middle stage's figure needs a band at least 14px tall to sit on; thinner ones read
          // in the tooltip.
          priority: isActive
            ? Infinity
            : shownMode && arrived(b.fill) && (end || b.bottom - b.top >= 14)
              ? (lit ? 2e15 : 1e15) + (end ? 1e14 : 0) + node.value
              : 0,
          lifted: isActive,
        };
      }),
      { bounds: { left: 0, top: STAGE_ROW - 2, right: w, bottom: h }, obstacles },
    );
    // Stage names over their columns.
    now.stageX.forEach((x, s) => {
      const el = stageEls.current[s];
      if (!el) return;
      const at = s === 0 ? x : s === last ? x + nw : x + nw / 2;
      el.style.left = `${at}px`;
    });
    if (tip.current && focus) {
      let mark: Rect;
      let order: ("right" | "left" | "above" | "below")[];
      if (focus.node) {
        const node = now.nodes[focus.node.index];
        const b = boxOf(node);
        // Keep clear of the node's own label, which grows while in focus.
        const reach = labelWidth(node) * LIFT + LABEL_GAP;
        const left = node.stage === 0 ? outside : node.stage === last ? !outside : false;
        mark = {
          left: b.left - 6 - (left ? reach : 0),
          right: b.right + 6 + (left ? 0 : reach),
          top: b.top,
          bottom: b.bottom,
        };
        order = ["right", "left", "above", "below"];
      } else {
        // A flow's trace runs on through other stages, so the card goes over or under it.
        const l = now.links[focus.link!.index];
        mark = {
          left: l.x0,
          right: l.x1,
          top: Math.min(l.sy[0], l.ty[0]),
          bottom: Math.max(l.sy[1], l.ty[1]),
        };
        order = ["above", "below", "right", "left"];
      }
      moveTip(
        tip.current,
        placeAround(tip.current, mark, { left: 4, top: 4, right: w - 4, bottom: h - 4 }, order),
      );
    }
  }
  // A change of focus moves the tooltip and labels even when nothing springs.
  const lastFrame = useRef<{ frames: BarFrame[]; w: number; h: number } | null>(null);
  useEffect(() => {
    const f = lastFrame.current;
    if (f) onFrame(f.frames, f.w, f.h);
  });

  /** The node or flow under a point, as an item index. */
  function pick(x: number, y: number, w: number, h: number): number | null {
    const now = layoutAt(w, h);
    for (const node of now.nodes)
      if (x >= node.x0 - 5 && x <= node.x1 + 5 && y >= node.y0 - 2 && y <= node.y1 + 2)
        return node.index;
    const link = alluvialLinkAt(now.links, x, y, 1.5);
    return link === null ? null : n + link;
  }

  /* ——— Words ——— */
  const stageName = (s: number) => stages[s] ?? `Stage ${s + 1}`;
  const value = (v: number) => plainValue(v, format);
  const kept = (node: AlluvialNode) =>
    node.stage > 0
      ? (laid.links.find(
          (l) =>
            l.stage === node.stage - 1 &&
            laid.nodes[l.target].index === node.index &&
            laid.nodes[l.source].key === node.key,
        )?.value ?? 0)
      : 0;
  const speak = (item: Item) => {
    if (describe) return describe(item);
    if (item.node) {
      const node = item.node;
      const share = laid.totals[node.stage] ? node.value / laid.totals[node.stage] : 0;
      const stay =
        node.stage > 0
          ? `; ${value(kept(node))} were ${nameOf(node.key)} in ${stageName(node.stage - 1)}`
          : "";
      return `${nameOf(node.key)} in ${stageName(node.stage)}: ${value(node.value)}, ${plainShare(share)} of the stage${stay}.`;
    }
    const l = item.link;
    const s = laid.nodes[l.source],
      t = laid.nodes[l.target];
    return `${nameOf(s.key)} to ${nameOf(t.key)}, ${stageName(l.stage)} to ${stageName(l.stage + 1)}: ${value(l.value)}, ${plainShare(l.value / s.value)} of ${nameOf(s.key)}.`;
  };

  let rows: TooltipRow[] = [];
  let title: ReactNode = null;
  if (focus?.node) {
    const node = focus.node;
    const c = colourOf(node.key).css;
    title = (
      <>
        <span translate={config[node.key]?.translate === false ? "no" : undefined} className={styles.tipStrong}>{nameOf(node.key)}</span> · {stageName(node.stage)}
      </>
    );
    rows = [
      {
        label: words.total,
        color: c,
        value: <Figure value={node.value} {...format} className={roles.figureS} />,
      },
      ...(kept(node) > 0
        ? [
            {
              label: words.stayedFrom(stageName(node.stage - 1)),
              color: c,
              muted: true,
              value: (
                <Figure
                  value={kept(node)}
                  {...format}
                  className={`${roles.figureS} ${mutedText}`}
                />
              ),
            },
          ]
        : []),
      {
        label: words.of(stageName(node.stage)),
        color: "var(--chart-ink-3)",
        muted: true,
        value: (
          <Figure
            value={laid.totals[node.stage] ? node.value / laid.totals[node.stage] : 0}
            kind="percent"
            decimals={1}
            className={`${roles.figureS} ${mutedText}`}
          />
        ),
      },
    ];
  } else if (focus?.link) {
    const l = focus.link;
    const s = laid.nodes[l.source],
      t = laid.nodes[l.target];
    title = (
      <>
        <span translate={config[s.key]?.translate === false ? "no" : undefined}>{nameOf(s.key)}</span> → <span translate={config[t.key]?.translate === false ? "no" : undefined} className={styles.tipStrong}>{nameOf(t.key)}</span> ·{" "}
        {stageName(l.stage)}–{stageName(l.stage + 1)}
      </>
    );
    rows = [
      {
        label: words.moved,
        color: colourOf(t.key).css,
        value: <Figure value={l.value} {...format} className={roles.figureS} />,
      },
      {
        label: <span translate={config[s.key]?.translate === false ? "no" : undefined}>{words.of(nameOf(s.key))}</span>,
        color: colourOf(s.key).css,
        muted: true,
        value: (
          <Figure
            value={s.value ? l.value / s.value : 0}
            kind="percent"
            decimals={1}
            className={`${roles.figureS} ${mutedText}`}
          />
        ),
      },
    ];
  }

  const shownSlices = status ? [] : alluvialSlices(laid, colourBy, trace);
  const activeStage =
    focus?.node?.stage ?? (focus?.link ? [focus.link.stage, focus.link.stage + 1] : null);

  return (
    <ChartScope theme={theme} className={className}>
      <div ref={wrap} className={styles.chart}>
        <ChartFrame
          credit={<LiquidCredit />}
          theme={theme}
          height={plotHeight}
          insets={{ left: 0, right: 0, top: 0, bottom: 0 }}
          count={status ? 0 : n}
          active={status ? null : active}
          onActiveChange={setActive}
          plotRef={liquidBox}
          pick={(x, y, size) => (status ? null : pick(x, y, size.width, size.height))}
          keys={(key, current) => {
            if (status || !n) return undefined;
            if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(key))
              return undefined;
            return alluvialStep(laid, current, key);
          }}
          label={`${label}. Left and Right move across stages, Up and Down within one.`}
          describe={(index) => (items[index] ? speak(items[index]) : "")}
          table={{
            caption: label,
            columns: [words.start, words.end, words.moved],
            rows: laid.links.map((l) => [
              `${nameOf(laid.nodes[l.source].key)}, ${stageName(l.stage)}`,
              `${nameOf(laid.nodes[l.target].key)}, ${stageName(l.stage + 1)}`,
              value(l.value),
            ]),
          }}
        >
          <canvas ref={liquidCanvas} aria-hidden="true" style={{ opacity: flatFlows ? 0 : 1 }} />
          {flatFlows && !status && (
            <svg className={styles.layer} aria-hidden="true">
              {shownSlices.map((slice) => (
                <path
                  key={slice.key}
                  className={styles.flatRibbon}
                  data-lit={slice.traced !== false}
                  data-focus={Boolean(slice.traced) && focus?.link?.index === slice.link}
                  d={bandPath({ ...slice, colour: [0, 0, 0] })}
                  style={{ "--flow": colourOf(slice.colour).css } as CSSProperties}
                />
              ))}
            </svg>
          )}
          <CapsuleLayer
            theme={theme}
            replay={replay}
            flat={style.materials.node === "flat"}
            layout={nodeMarks}
            onFrame={(frames, w, h) => {
              lastFrame.current = { frames, w, h };
              onFrame(frames, w, h);
            }}
          />
          {!status &&
            stages.map((stage, s) => (
              <span
                key={s}
                ref={(el) => {
                  stageEls.current[s] = el;
                }}
                className={`${styles.stage} ${roles.caption}`}
                data-edge={s === 0 ? "first" : s === stages.length - 1 ? "last" : undefined}
                data-active={
                  Array.isArray(activeStage) ? activeStage.includes(s) : activeStage === s
                }
              >
                {stage}
              </span>
            ))}
          {status === "loading" && (
            <ChartState kind="loading" skeleton={RELATIONS_SKELETON.alluvial} />
          )}
          {status && status !== "loading" && (
            <ChartState
              kind={status}
              message={
                status === "error"
                  ? typeof error === "boolean"
                    ? undefined
                    : error
                  : typeof empty === "boolean"
                    ? undefined
                    : empty
              }
            />
          )}
          {!status &&
            laid.nodes.map((node) => {
              const isActive = focus?.node?.index === node.index;
              const end = node.stage === 0 || node.stage === laid.stages - 1;
              const named = isActive || labels === "all" || end;
              return (
                <ValueLabel key={node.id} ref={valueLabels.ref(node.id)} active={isActive}>
                  <span
                    className={`${styles.text} ${end ? "" : styles.over} ${roles.lift}`}
                    style={{ opacity: focus && !nodeLit(node.index) ? 0.38 : undefined }}
                  >
                    {named && (
                      <span translate={config[node.key]?.translate === false ? "no" : undefined} className={`${styles.name} ${roles.label}`}>{nameOf(node.key)}</span>
                    )}
                    <Figure value={node.value} {...format} className={roles.figureS} />
                  </span>
                </ValueLabel>
              );
            })}
          {!status && tooltip && focus && <ChartTooltip ref={tip} title={title} rows={rows} />}
        </ChartFrame>
      </div>
    </ChartScope>
  );
}

/** Beside, over or under the mark in the given order of preference, inside the bounds; the spot
 * that covers least of the mark wins. */
function placeAround(
  tip: HTMLElement,
  mark: Rect,
  bounds: Rect,
  order: readonly ("right" | "left" | "above" | "below")[],
) {
  const w = tip.offsetWidth,
    h = tip.offsetHeight,
    gap = 12;
  const fit = (left: number, top: number) => ({
    left: Math.max(bounds.left, Math.min(bounds.right - w, left)),
    top: Math.max(bounds.top, Math.min(bounds.bottom - h, top)),
  });
  const spots = {
    right: fit(mark.right + gap, mark.top - 4),
    left: fit(mark.left - gap - w, mark.top - 4),
    above: fit((mark.left + mark.right) / 2 - w / 2, mark.top - gap - h),
    below: fit((mark.left + mark.right) / 2 - w / 2, mark.bottom + gap),
  };
  const candidates = order.map((side) => spots[side]);
  const cover = (c: { left: number; top: number }) =>
    Math.max(0, Math.min(c.left + w, mark.right) - Math.max(c.left, mark.left)) *
    Math.max(0, Math.min(c.top + h, mark.bottom) - Math.max(c.top, mark.top));
  let best = candidates[0],
    score = Infinity;
  candidates.forEach((c, i) => {
    const value = cover(c) * 10 + i;
    if (value < score) {
      score = value;
      best = c;
    }
  });
  return { left: Math.round(best.left * 100) / 100, top: Math.round(best.top * 100) / 100 };
}
