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
  LIFT,
  mutedText,
  resolveStyle,
  textWidth,
  TooltipFoot,
  TYPE,
  useActive,
  type ChartConfig,
  type Density,
  type LabelMode,
  type Rect,
  type Rgb,
  type Theme,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import {
  chordLayout,
  chordStep,
  groupAt,
  insidePolygon,
  placeChordTip,
  placeRimLabels,
  ribbonOutline,
  ribbonPath,
  rimBox,
  type Chord,
  type ChordFlowDatum,
  type ChordGroup,
  type ChordGroupDatum,
  type RibbonGeometry,
} from "./chord-layout";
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
import { useRingMarks, type RingFrame, type RingLayout } from "@/components/liquid-charts/liquid/rings";
import { useEffect, useMemo, useRef, type CSSProperties, type ReactNode } from "react";
import { useLiquidRibbons, type LiquidRibbon } from "./ribbon-liquid";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { createRingGlass } from "@/components/liquid-charts/liquid/glass";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import { TAU } from "@/components/liquid-charts/liquid/core/arc";
import "./relations.css";

const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-relations-");

export type ChordDiagramProps = {
  /** The groups round the rim, in order. Each key names its colour and label in `config`. */
  groups: readonly ChordGroupDatum[];
  /** What flows from one group to another (and, if any, within a group). */
  flows: readonly ChordFlowDatum[];
  config: ChartConfig;
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  height?: number;
  density?: Density;
  /** Directed: each flow is its own ribbon, from its origin's arc to an arrowhead at its
   * destination, and an arc is as long as what its group sends plus what it receives.
   * Undirected (the default): each pair shares one ribbon whose ends are as wide as what each
   * side sends the other, and an arc is as long as what its group sends. */
  directed?: boolean;
  /** Which end colours a ribbon: `source` (the default; undirected, the side that sends more, so
   * a pair reads as its net direction) or `target` (where it lands). Never a blend. */
  colourBy?: "source" | "target";
  /** Groups as given (the default) or largest first. */
  sort?: "given" | "total";
  /** The group or chord in focus: groups first, in order, then chords. */
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  /** Rim labels: `auto`/`all` every one that fits (largest first), `none` only the one in focus. */
  labels?: LabelMode;
  tooltip?: boolean;
  format?: RelationsFormat;
  material?: "glass" | "flat";
  loading?: boolean;
  empty?: boolean | ReactNode;
  error?: boolean | ReactNode;
  replay?: number;
  label: string;
  /** One sentence for the group or chord in focus, read aloud. */
  describe?: (item: { group?: ChordGroup; chord?: Chord }) => string;
  className?: string;
};

const FALLBACK: Rgb = [0.56, 0.49, 1];
type Item = { group: ChordGroup; chord?: undefined } | { chord: Chord; group?: undefined };

/**
 * A chord diagram: groups as glass arcs round the rim, and the flows between them as liquid
 * ribbons inside the circle, each in one colour (its source's, or its target's). Hover a group to
 * light its ribbons, the rest goes graphite; hover a ribbon for both directions and its share.
 * Labels sit round the rim and never collide. Arrow keys: Left and Right round the groups, Up and
 * Down through the group's ribbons. Arcs sweep in, then ribbons pour from their sources; new data
 * springs every end. Without WebGL the same ring and ribbons draw flat.
 */
export function ChordDiagram({
  groups: groupData,
  flows,
  config,
  theme: themeProp,
  height,
  density = "standard",
  directed = false,
  colourBy = "source",
  sort = "given",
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
}: ChordDiagramProps) {
  const theme = usePageTheme(themeProp);
  const tile = density === "tile";
  const wrap = useRef<HTMLDivElement>(null);
  const width = useWidth(wrap);
  const narrow = width > 0 && width < 480;
  const asked = height ?? (tile ? 240 : density === "hero" ? 500 : 420);
  const [active, setActive] = useActive(activeProp, onActiveChange);
  const tip = useRef<HTMLDivElement>(null);
  const home = useRef<number | null>(null);

  /* ——— Names and colours ——— */
  const nameOf = (key: string) => nameFor(config, key, groupData.find((g) => g.key === key)?.name);
  const colours = useMemo(() => {
    const map = new Map<string, { css: string; rgb: Rgb }>();
    groupData.forEach((g, i) => {
      const css = colourFor(config, g.key, i, theme);
      map.set(g.key, { css, rgb: cssToRgb(css) ?? FALLBACK });
    });
    return map;
  }, [groupData, config, theme]);
  const colourOf = (key: string) =>
    colours.get(key) ?? { css: "var(--chart-ink-3)", rgb: FALLBACK };

  /* ——— Layout: the chords once, then their geometry for the plot's size ——— */
  const base = useMemo(
    () => chordLayout(groupData, flows, { directed, sort }),
    [groupData, flows, directed, sort],
  );
  const showNames = labels !== "none" && !tile;
  const showFigures = showNames && !narrow;
  const labelWidth = (g: ChordGroup) =>
    textWidth(nameOf(g.key), TYPE.label) +
    (showFigures ? 6 + figureWidth(formatValue(g.value, format), TYPE.figure) : 0);
  const widest = base.groups.reduce((w, g) => (g.value > 0 ? Math.max(w, labelWidth(g)) : w), 0);
  const roomFor = (w: number) =>
    showNames ? Math.min(widest * LIFT + 12, w * (narrow ? 0.19 : 0.26)) : 8;
  // A circle is as tall as it is wide: on a narrow card the plot gives back the height it can't use.
  const plotHeight = narrow
    ? Math.min(asked, Math.round(width - 2 * roomFor(width) + (showNames ? 60 : 16)))
    : asked;

  function geometryOf(w: number, h: number) {
    const room = roomFor(w);
    const outer = Math.max(36, Math.min(w / 2 - room, h / 2 - (showNames ? 26 : 8)));
    const ringWidth = Math.max(7, Math.min(13, outer * 0.075));
    const inner = outer - ringWidth;
    return {
      cx: w / 2,
      cy: h / 2,
      outer,
      inner,
      ringRadius: outer - ringWidth / 2,
      ringWidth,
      ribbon: inner - 2.5,
      labelRadius: outer + 7,
      head: directed ? Math.max(5, Math.min(11, outer * 0.055)) : 0,
      pad: Math.max(0.018, Math.min(0.07, 6 / Math.max(outer, 1))),
    };
  }
  const layoutAt = (w: number, h: number) => {
    const g = geometryOf(w, h);
    return { g, ...chordLayout(groupData, flows, { directed, sort, padAngle: g.pad }) };
  };
  const laid = layoutAt(width || 600, plotHeight);
  const n = laid.groups.length;
  const items: Item[] = [
    ...laid.groups.map((group) => ({ group })),
    ...laid.chords.map((chord) => ({ chord })),
  ];
  const nothing = empty || (!loading && !error && !laid.chords.length && width > 0);
  const status = loading ? "loading" : error ? "error" : nothing ? "empty" : null;

  const style = resolveStyle({
    geometry: "circular",
    marks: ["solid", "flow"],
    measure: "flow",
    markCount: laid.groups.length,
    density,
    material,
  });
  useEffect(() => {
    if (process.env.NODE_ENV === "production") return;
    for (const warning of style.warnings) console.warn(`[ChordDiagram] ${warning.message}`);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [style.warnings.map((w) => w.rule).join()]);
  const liquidWanted = style.materials.flow === "liquid";

  /* ——— Focus ——— */
  const focus = active !== null && !status ? (items[active] ?? null) : null;
  // Chords are compared by index: every size lays them out afresh.
  const pairOf = (c: Chord) =>
    laid.chords.find(
      (o) =>
        o.index !== c.index &&
        o.source.group === c.target.group &&
        o.target.group === c.source.group,
    ) ?? null;
  const focusPair = focus?.chord && directed ? pairOf(focus.chord) : null;
  const chordLit = (c: Chord) => {
    if (!focus) return true;
    if (focus.chord) return c.index === focus.chord.index || c.index === focusPair?.index;
    return c.source.group === focus.group.index || c.target.group === focus.group.index;
  };
  const litGroups = new Set<number>();
  if (focus?.group) litGroups.add(focus.group.index);
  for (const c of laid.chords)
    if (focus && chordLit(c)) {
      litGroups.add(c.source.group);
      litGroups.add(c.target.group);
    }
  const groupLit = (i: number) => !focus || litGroups.has(i);
  const chordColour = (c: Chord) =>
    colourOf(laid.groups[colourBy === "target" ? c.target.group : c.source.group].key);

  /* ——— The ring ——— */
  function ringLayout(w: number, h: number): RingLayout {
    const now = layoutAt(w, h);
    const g = now.g;
    return {
      ring: { cx: g.cx, cy: g.cy, radius: g.ringRadius, width: g.ringWidth, gap: 0, bevel: 3 },
      marks: status
        ? []
        : now.groups
            .filter((group) => group.end - group.start > 1e-6)
            .map((group) => ({
              key: group.key,
              start: group.start,
              end: group.end,
              tint: colourOf(group.key).rgb,
              lit: groupLit(group.index) ? 1 : 0,
              pop: focus?.group?.index === group.index ? 5 : 0,
            })),
      sweep: { from: 0, span: TAU },
    };
  }

  /* ——— The ribbons ——— */
  const geometryOfChord = (c: Chord, g: ReturnType<typeof geometryOf>): RibbonGeometry => ({
    cx: g.cx,
    cy: g.cy,
    radius: g.ribbon,
    source: [c.source.start, c.source.end],
    target: [c.target.start, c.target.end],
    head: directed && !c.self ? g.head : 0,
  });
  /** Bigger ribbons underneath, so small flows stay visible; those in focus on top. */
  const drawOrder = (chords: readonly Chord[]) =>
    [...chords].sort((a, b) => {
      const fa = focus && chordLit(a) ? 1 : 0,
        fb = focus && chordLit(b) ? 1 : 0;
      return fa - fb || b.forward + b.backward - (a.forward + a.backward) || a.index - b.index;
    });
  function ribbonLayout(w: number, h: number): LiquidRibbon[] {
    if (status) return [];
    const now = layoutAt(w, h);
    return drawOrder(now.chords).map((c) => {
      const lit = chordLit(c);
      return {
        key: c.key,
        ...geometryOfChord(c, now.g),
        colour: chordColour(c).rgb,
        lit: lit ? 1 : 0,
        focus: !focus || !lit ? 0 : focus.chord ? (c.index === focus.chord.index ? 1 : 0.45) : 0.5,
        delay: 0.5 + 0.55 * (c.source.start / TAU),
        bloom: narrow ? 0.6 : 1,
      };
    });
  }
  const {
    available: liquidAvailable,
    box: liquidBox,
    canvas: liquidCanvas,
  } = useLiquidRibbons({ theme, replay, layout: ribbonLayout });
  const flat = !liquidWanted || !liquidAvailable;

  /* ——— Labels and the tooltip ride the ring ——— */
  const labelEls = useRef(new Map<string, HTMLDivElement>());
  const placedLabels = useRef(new Map<string, Rect>());
  function place(frame: RingFrame) {
    const g = geometryOf(frame.width, frame.height);
    const bounds = { left: 2, top: 2, right: frame.width - 2, bottom: frame.height - 2 };
    const requests = frame.segments.map((s) => {
      const el = labelEls.current.get(s.key);
      const group = laid.groups.find((x) => x.key === s.key);
      const isActive = focus?.group?.key === s.key;
      const k = isActive ? LIFT : 1;
      const shown = labels === "none" || tile ? isActive : arrived(s.fill ?? 0) || isActive;
      return {
        id: s.key,
        angle: (s.start + s.end) / 2,
        width: (el?.offsetWidth ?? 0) * k,
        height: (el?.offsetHeight ?? 0) * k,
        priority:
          !shown || !group
            ? 0
            : isActive
              ? Infinity
              : (groupLit(group.index) ? 1e12 : 0) + group.value,
      };
    });
    const placed = placeRimLabels(requests, {
      cx: g.cx,
      cy: g.cy,
      radius: g.labelRadius,
      bounds,
    });
    placedLabels.current.clear();
    placed.forEach((p, i) => {
      const el = labelEls.current.get(p.id);
      if (!el) return;
      const r = requests[i];
      const natural = { width: el.offsetWidth, height: el.offsetHeight };
      // The solver placed the grown box; the element keeps its natural box and grows from the
      // side nearest the ring.
      const sin = Math.sin(p.angle),
        cos = Math.cos(p.angle);
      const align = sin > 0.3 ? "left" : sin < -0.3 ? "right" : "center";
      const spareX = r.width - natural.width,
        spareY = r.height - natural.height;
      const x = align === "right" ? spareX : align === "left" ? 0 : spareX / 2;
      const y = cos > 0.3 ? spareY : cos < -0.3 ? 0 : spareY / 2;
      el.style.transform = `translate(${p.left + x}px, ${p.top + y}px)`;
      el.dataset.align = align;
      el.dataset.shown = String(p.visible);
      el.style.visibility = "visible";
      if (p.visible)
        placedLabels.current.set(p.id, {
          left: p.left,
          top: p.top,
          right: p.left + r.width,
          bottom: p.top + r.height,
        });
    });

    if (tip.current && focus) {
      const ring = { cx: g.cx, cy: g.cy, outer: g.outer };
      const avoid: Rect[] = [];
      const near = (angle: number) => {
        const box = rimBox(angle, { width: 26, height: 26 }, { ...ring, radius: g.outer });
        avoid.push(box);
      };
      let angle: number;
      if (focus.group) {
        angle = (focus.group.start + focus.group.end) / 2;
        const own = placedLabels.current.get(focus.group.key);
        if (own) avoid.push(own);
        near(angle);
      } else {
        const c = focus.chord!;
        const a = (c.source.start + c.source.end) / 2,
          b = (c.target.start + c.target.end) / 2;
        angle = a;
        near(a);
        near(b);
        for (const key of [laid.groups[c.source.group].key, laid.groups[c.target.group].key]) {
          const own = placedLabels.current.get(key);
          if (own) avoid.push(own);
        }
      }
      moveTip(
        tip.current,
        placeChordTip(
          { width: tip.current.offsetWidth, height: tip.current.offsetHeight },
          ring,
          angle,
          bounds,
          avoid,
        ),
      );
    }
  }
  const {
    box: ringsBox,
    canvas: ringsCanvas,
    frame: ringsFrame,
    svg: ringsSvg,
  } = useRingMarks({
    glass: createRingGlass,
    theme,
    replay,
    material: style.materials.solid === "glass" ? (material ?? "glass") : "flat",
    layout: ringLayout,
    onFrame: place,
  });
  // A change of focus moves the tooltip even when nothing springs.
  useEffect(() => {
    if (ringsFrame.current) place(ringsFrame.current);
  });

  /** The group or chord under a point, as an item index. */
  function pick(x: number, y: number, w: number, h: number): number | null {
    const now = layoutAt(w, h);
    const g = now.g;
    const group = groupAt(
      now.groups,
      { cx: g.cx, cy: g.cy, inner: g.inner, outer: g.outer + 5 },
      x,
      y,
    );
    if (group !== null) return group;
    if (Math.hypot(x - g.cx, y - g.cy) > g.ribbon + 2) return null;
    // Top-most first: the reverse of the draw order.
    const order = drawOrder(now.chords).reverse();
    for (const c of order)
      if (insidePolygon(ribbonOutline(geometryOfChord(c, g), 20), x, y)) return n + c.index;
    return null;
  }

  /* ——— Words ——— */
  const groupName = (i: number) => nameOf(laid.groups[i].key);
  const value = (v: number) => plainValue(v, format);
  const net = (g: ChordGroup) => g.in - g.out;
  const speak = (item: Item) => {
    if (describe) return describe(item);
    if (item.group) {
      const g = item.group;
      return directed
        ? `${nameOf(g.key)}: ${value(g.out)} out, ${value(g.in)} in, net ${formatValue(net(g), { ...format, signed: true })}.`
        : `${nameOf(g.key)}: sends ${value(g.out)}, receives ${value(g.in)}; ${plainShare(laid.total ? g.out / laid.total : 0)} of all.`;
    }
    const c = item.chord;
    const s = groupName(c.source.group),
      t = groupName(c.target.group);
    const out = laid.groups[c.source.group].out;
    if (c.self) return `Within ${s}: ${value(c.forward)}.`;
    return `${s} to ${t}: ${value(c.forward)}; ${t} to ${s}: ${value(c.backward)}; ${plainShare(out ? c.forward / out : 0)} of what ${s} sends.`;
  };

  let rows: TooltipRow[] = [];
  let title: ReactNode = null;
  let foot: ReactNode = null;
  if (focus?.group) {
    const g = focus.group;
    const c = colourOf(g.key).css;
    title = nameOf(g.key);
    rows = [
      {
        label: directed ? "Out" : "Sends",
        color: c,
        value: <Figure value={g.out} {...format} className={roles.figureS} />,
      },
      {
        label: directed ? "In" : "Receives",
        color: c,
        muted: true,
        value: <Figure value={g.in} {...format} className={`${roles.figureS} ${mutedText}`} />,
      },
    ];
    if (directed)
      foot = (
        <TooltipFoot>
          Net <Figure value={net(g)} {...format} signed />
        </TooltipFoot>
      );
    else
      foot = (
        <TooltipFoot>
          <Figure value={laid.total ? g.out / laid.total : 0} kind="percent" decimals={1} /> of all
        </TooltipFoot>
      );
  } else if (focus?.chord) {
    const c = focus.chord;
    const s = laid.groups[c.source.group],
      t = laid.groups[c.target.group];
    if (c.self) {
      title = `Within ${nameOf(s.key)}`;
      rows = [
        {
          label: "Flow",
          color: colourOf(s.key).css,
          value: <Figure value={c.forward} {...format} className={roles.figureS} />,
        },
      ];
    } else {
      title = (
        <>
          {nameOf(s.key)} {directed ? "→" : "and"}{" "}
          <span className={styles.tipStrong}>{nameOf(t.key)}</span>
        </>
      );
      rows = [
        {
          label: `To ${nameOf(t.key)}`,
          color: colourOf(s.key).css,
          value: <Figure value={c.forward} {...format} className={roles.figureS} />,
        },
        {
          label: `To ${nameOf(s.key)}`,
          color: colourOf(t.key).css,
          muted: true,
          value: (
            <Figure value={c.backward} {...format} className={`${roles.figureS} ${mutedText}`} />
          ),
        },
      ];
      foot = (
        <TooltipFoot>
          <Figure value={s.out ? c.forward / s.out : 0} kind="percent" decimals={1} /> of what{" "}
          {nameOf(s.key)} sends
        </TooltipFoot>
      );
    }
  }

  return (
    <ChartScope theme={theme} className={className}>
      <div ref={wrap} className={styles.chart}>
        <ChartFrame
          credit={<LiquidCredit />}
          theme={theme}
          height={plotHeight}
          insets={{ left: 0, right: 0, top: 0, bottom: 0 }}
          count={status ? 0 : items.length}
          active={status ? null : active}
          onActiveChange={(index) => {
            if (index !== null && index < n) home.current = index;
            else if (index !== null && laid.chords[index - n] && home.current === null)
              home.current = laid.chords[index - n].source.group;
            setActive(index);
          }}
          plotRef={ringsBox}
          pick={(x, y, size) => (status ? null : pick(x, y, size.width, size.height))}
          keys={(key, current) => {
            if (status || !items.length) return undefined;
            if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(key))
              return undefined;
            const next = chordStep(laid, current, key, home.current);
            if (next !== null && next < n) home.current = next;
            return next;
          }}
          label={`${label}. Left and Right move round the groups, Up and Down through a group’s ribbons.`}
          describe={(index) => (items[index] ? speak(items[index]) : "")}
          table={{
            caption: label,
            columns: ["From", "To", "Flow", "Share of sender"],
            rows: laid.chords.flatMap((c) => {
              const row = (from: number, to: number, v: number) => [
                groupName(from),
                groupName(to),
                value(v),
                plainShare(laid.groups[from].out ? v / laid.groups[from].out : 0),
              ];
              if (directed || c.self) return [row(c.source.group, c.target.group, c.forward)];
              return [
                row(c.source.group, c.target.group, c.forward),
                ...(c.backward > 0 ? [row(c.target.group, c.source.group, c.backward)] : []),
              ];
            }),
          }}
        >
          <div ref={liquidBox} className={styles.box}>
            <canvas ref={liquidCanvas} aria-hidden="true" style={{ opacity: flat ? 0 : 1 }} />
          </div>
          {flat && !status && (
            <svg className={styles.layer} aria-hidden="true">
              {drawOrder(laid.chords).map((c) => (
                <path
                  key={c.key}
                  className={styles.flatRibbon}
                  data-lit={chordLit(c)}
                  data-focus={focus?.chord?.index === c.index}
                  d={ribbonPath(geometryOfChord(c, laid.g))}
                  style={{ "--flow": chordColour(c).css } as CSSProperties}
                />
              ))}
            </svg>
          )}
          <svg ref={ringsSvg} className={styles.layer} aria-hidden="true" />
          <canvas ref={ringsCanvas} className={styles.canvas} aria-hidden="true" />
          {status === "loading" && (
            <ChartState kind="loading" skeleton={RELATIONS_SKELETON.chord} />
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
            laid.groups.map((g) =>
              g.value > 0 ? (
                <div
                  key={g.key}
                  ref={(el) => {
                    if (el) labelEls.current.set(g.key, el);
                    else labelEls.current.delete(g.key);
                  }}
                  className={styles.label}
                  data-figure-active={focus?.group?.index === g.index}
                  data-active={focus?.group?.index === g.index}
                  data-dim={Boolean(focus) && !groupLit(g.index)}
                  aria-hidden="true"
                >
                  <span className={`${styles.text} ${roles.lift}`}>
                    <span className={`${styles.name} ${roles.label}`}>{nameOf(g.key)}</span>
                    {showFigures && (
                      <Figure value={g.value} {...format} className={roles.figureS} />
                    )}
                  </span>
                </div>
              ) : null,
            )}
          {!status && tooltip && focus && (
            <ChartTooltip ref={tip} title={title} rows={rows} footer={foot ?? undefined} />
          )}
        </ChartFrame>
      </div>
    </ChartScope>
  );
}
