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

/* Parts the area charts share: the value axis, references and events, the x axis, the tooltip
 * card, and the helpers that move markers and cards. Used by `AreaChart` and its stream and
 * threshold variants. */

import {
  EventMarker,
  Figure,
  Gridlines,
  moveTooltip,
  mutedText,
  NameText,
  plotRect,
  ReferenceBand,
  ReferenceLine,
  TooltipExtra,
  useChartFrame,
  type Insets,
  type Rect,
  namedVisibility,
  type ValueAxis as AxisMode,
} from "@/components/liquid-charts/liquid/core";
import {
  textWidth,
  timeTickFormat,
  timeTicks,
  TYPE,
  xLabelVisibility,
  xPositions,
  type AreaFormat,
  type AreaModel,
} from "./layout";
import {
  forwardRef,
  useContext,
  type CSSProperties,
  type ForwardedRef,
  type ReactNode,
} from "react";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import type { AreaEvent, AreaReference } from "./area-chart";
import "@/components/liquid-charts/liquid/core/type.css";
import "@/components/liquid-charts/liquid/core/core.css";
import "./area-chart.css";
const roles = cssModule(undefined, "lc-type-");
const core = cssModule(undefined, "lc-core-");
const styles = cssModule(undefined, "lc-area-chart-");

export const plain = (node: ReactNode, fallback: string) =>
  typeof node === "string" || typeof node === "number" ? String(node) : fallback;
const warned = new Set<string>();
/** A development warning, once per message per page. */
export function warnOnce(message: string) {
  if (warned.has(message)) return;
  warned.add(message);
  console.warn(message);
}

export const valueToY = (value: number, plot: Rect, domain: readonly [number, number]) =>
  plot.bottom - ((value - domain[0]) / (domain[1] - domain[0] || 1)) * (plot.bottom - plot.top);

/** Moves a focus marker to a point (or hides it). The engine already glides the focus, so the
 * marker follows it directly rather than easing behind it. */
export function moveMarker(node: HTMLSpanElement | null, at: { x: number; y: number } | null) {
  if (!node) return;
  node.style.transition = "opacity 160ms ease-out";
  if (at)
    node.style.transform = `translate(${Math.round(at.x * 100) / 100}px, ${Math.round(at.y * 100) / 100}px)`;
  node.dataset.visible = String(!!at);
}

/** Sets the tooltip at a spot: in place the first time, then gliding (its CSS transition). */
export function place(card: HTMLElement, left: number, top: number) {
  moveTooltip(card, left, top);
}

/* ——— Axes and references ——— */

export function ValueAxis({
  ticks,
  format,
  domain,
  insets,
  mode = "full",
  graduations,
}: {
  ticks: readonly number[];
  format: (value: number) => string;
  domain: readonly [number, number];
  insets: Insets;
  /** How the axis is drawn (core `ValueAxis`): every tick, quiet, or the zero line alone. */
  mode?: AxisMode;
  /** The ticks a ruler's marks run between, when some of `ticks` gave way (core `Gridlines`). */
  graduations?: readonly number[];
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const plot = plotRect(size, insets);
  return (
    <Gridlines
      values={ticks}
      position={(v) => valueToY(v, plot, domain)}
      format={format}
      mode={mode}
      graduations={graduations}
    />
  );
}

export function Bands({
  references,
  domain,
  insets,
}: {
  references: readonly AreaReference[];
  domain: readonly [number, number];
  insets: Insets;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const plot = plotRect(size, insets);
  return (
    <>
      {references.map((reference, i) =>
        "from" in reference ? (
          <ReferenceBand
            key={i}
            from={reference.from}
            to={reference.to}
            position={(v) => valueToY(v, plot, domain)}
            label={reference.label}
            tone={reference.tone}
          />
        ) : null,
      )}
    </>
  );
}

export function Marks({
  references,
  events,
  domain,
  insets,
  count,
  times,
}: {
  references: readonly AreaReference[];
  events: readonly AreaEvent[];
  domain: readonly [number, number];
  insets: Insets;
  count: number;
  times: readonly number[] | null;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const plot = plotRect(size, insets);
  const xs = xPositions(count, plot.left, plot.right, times);
  return (
    <>
      {references.map((reference, i) =>
        "value" in reference ? (
          <ReferenceLine
            key={i}
            value={reference.value}
            position={(v) => valueToY(v, plot, domain)}
            label={reference.label}
            tone={reference.tone}
            dashed={reference.dashed}
          />
        ) : null,
      )}
      {events.map((event, i) =>
        xs[event.index] === undefined ? null : (
          <EventMarker key={i} x={xs[event.index]} label={event.label} tone={event.tone} />
        ),
      )}
    </>
  );
}

/** Names under the points (or round time ticks), thinned to fit; the focused point's name sits in
 * a pill of the liquid's colour there. */
export function XAxis({
  count,
  times,
  names,
  insets,
  tint,
}: {
  count: number;
  times: readonly number[] | null;
  names: readonly string[];
  insets: Insets;
  tint: (t: number) => string;
}) {
  const { size, active } = useChartFrame();
  if (!size.width || !count) return null;
  const plot = plotRect(size, insets);
  const xs = xPositions(count, plot.left, plot.right, times);
  const width = plot.right - plot.left;
  const fit = (x: number, text: string) => {
    const half = textWidth(text, TYPE.label) / 2 + 2;
    return Math.max(half, Math.min(size.width - half, x));
  };
  const items: { key: string; x: number; text: string; active: boolean; t: number }[] = [];
  if (times && count > 1 && Number.isFinite(times[0]) && times[count - 1] !== times[0]) {
    const t0 = times[0],
      t1 = times[count - 1];
    const format = timeTickFormat(t1 - t0);
    const wanted = Math.max(2, Math.floor(width / 96));
    const room = active !== null ? textWidth(names[active], TYPE.label) / 2 + 30 : 0;
    for (const t of timeTicks(t0, t1, wanted)) {
      const x = plot.left + ((t - t0) / (t1 - t0)) * width;
      const text = format(t);
      if (active !== null && Math.abs(x - xs[active]) < room + textWidth(text, TYPE.label) / 2)
        continue;
      items.push({ key: `t${t}`, x, text, active: false, t: (x - plot.left) / width });
    }
  } else {
    const widest = names.reduce((w, name) => Math.max(w, textWidth(name, TYPE.label)), 0);
    // Names the host left empty were thinned on purpose: show the named ones that have room.
    const visible =
      names.some((name) => !name) && names.some(Boolean)
        ? namedVisibility(
            names,
            (a, b) =>
              Math.abs(xs[b] - xs[a]) >=
              (textWidth(names[a], TYPE.label) + textWidth(names[b], TYPE.label)) / 2 + 14,
          )
        : xLabelVisibility(xs, widest, active);
    names.forEach((name, i) => {
      if (visible[i] && i !== active)
        items.push({ key: `c${i}`, x: xs[i], text: name, active: false, t: 0 });
    });
  }
  if (active !== null && active < count)
    items.push({
      key: "active",
      x: xs[active],
      text: names[active],
      active: true,
      t: width ? (xs[active] - plot.left) / width : 0,
    });
  return (
    <div className={styles.xAxis} aria-hidden="true">
      {items.map((item) => (
        <span
          key={item.key}
          className={`${styles.x} ${roles.label}`}
          data-active={item.active}
          style={
            {
              left: fit(item.x, item.text),
              "--tint": item.active ? tint(item.t) : undefined,
            } as CSSProperties
          }
        >
          <NameText text={item.text} />
        </span>
      ))}
    </div>
  );
}

/* ——— The tooltip: a card of the liquid's colour ——— */

export const AreaTooltipCard = forwardRef(function AreaTooltipCard(
  {
    index,
    model,
    keys,
    line,
    percent,
    format,
    title,
    shortName,
    seriesName,
    swatch,
    tint,
    range,
    projected,
    extra,
  }: {
    index: number;
    model: AreaModel;
    keys: readonly string[];
    line: boolean;
    percent: boolean;
    format: AreaFormat;
    title: (i: number) => string;
    shortName: (i: number) => string;
    seriesName: (key: string) => ReactNode;
    swatch: (k: number) => string;
    tint: (i: number) => string;
    range: { lo: readonly number[]; hi: readonly number[]; label: string } | null;
    projected: boolean;
    /** A last line (a threshold area's distance from its threshold). */
    extra?: ReactNode;
  },
  ref: ForwardedRef<HTMLDivElement>,
) {
  const figure = (value: number, className: string, f: AreaFormat = format) => (
    <Figure
      value={value}
      kind={f.kind}
      decimals={f.decimals}
      signed={f.signed}
      unit={f.unit}
      currency={f.currency}
      className={className}
    />
  );
  const lo = range?.lo[index] ?? NaN,
    hi = range?.hi[index] ?? NaN;
  // A host's words (TooltipExtra) come last, as on every other family's card.
  const host = useContext(TooltipExtra);
  const extras = (
    <>
      {range && Number.isFinite(lo) && Number.isFinite(hi) && (
        <span className={styles.tipRange}>
          <span className={`${roles.caption} ${mutedText}`}>{range.label}</span>
          <span className={styles.between}>
            {figure(lo, `${roles.figureS} ${mutedText}`)}
            <span className={mutedText}>–</span>
            {figure(hi, `${roles.figureS} ${mutedText}`)}
          </span>
        </span>
      )}
      {projected && (
        <span className={`${styles.note} ${roles.caption}`}>
          <span className={styles.etch} aria-hidden="true" />
          Projected, not final
        </span>
      )}
      {extra}
      {host ? <span className={`${core.tooltipExtra} ${roles.caption}`}>{host}</span> : null}
    </>
  );

  if (keys.length === 1) {
    const value = model.raw[0][index];
    const before = index > 0 && Number.isFinite(model.raw[0][index - 1]) ? index - 1 : null;
    const name = title(index);
    const previousName = before === null ? "" : title(before);
    return (
      <div
        ref={ref}
        className={`${core.tooltip} ${styles.tip}`}
        data-layout="columns"
        style={{ "--tint": tint(index) } as CSSProperties}
        aria-hidden="true"
      >
        <span className={styles.columns}>
          <span className={styles.column}>
            {/* Each column's name is its title, in the casing role every tooltip title takes. */}
            <span className={`${styles.legend} ${roles.casing}`}>
              <span className={styles.dot} />
              {name}
            </span>
            {figure(value, `${roles.figureM} ${styles.value}`)}
          </span>
          {before !== null && (
            <span className={`${styles.column} ${styles.previous}`}>
              <span className={`${styles.legend} ${roles.casing}`}>
                <span className={`${styles.dot} ${styles.dotMuted}`} />
                {previousName.length > 14 ? shortName(before) : previousName}
              </span>
              {figure(model.raw[0][before], `${roles.figureS} ${styles.previousValue}`)}
            </span>
          )}
        </span>
        {extras}
      </div>
    );
  }

  const total = model.totals[index];
  return (
    <div
      ref={ref}
      className={`${core.tooltip} ${styles.tip}`}
      data-layout="rows"
      style={{ "--tint": tint(index) } as CSSProperties}
      aria-hidden="true"
    >
      <span className={`${core.tooltipTitle} ${roles.casing}`}>{title(index)}</span>
      {[...keys.keys()].reverse().map((k) => {
        const raw = model.raw[k][index];
        const share =
          Number.isFinite(total) && total ? (Number.isFinite(raw) ? raw : 0) / total : 0;
        return (
          <span key={keys[k]} className={core.tooltipRow}>
            <span className={core.swatch} style={{ background: swatch(k) }} />
            <span className={`${core.tooltipLabel} ${roles.label}`}>{seriesName(keys[k])}</span>
            {line ? (
              figure(raw, roles.figureS)
            ) : percent ? (
              <span className={styles.pair}>
                {figure(raw, `${roles.micro} ${mutedText}`, { ...format, signed: false })}
                {figure(share, roles.figureS, { kind: "percent", decimals: 0 })}
              </span>
            ) : (
              <span className={styles.pair}>
                {figure(share, `${roles.micro} ${mutedText}`, { kind: "percent", decimals: 0 })}
                {figure(raw, roles.figureS)}
              </span>
            )}
          </span>
        );
      })}
      {!line && (
        <span className={`${styles.total} ${roles.label}`}>
          <span>Total</span>
          {figure(total, roles.figureS)}
        </span>
      )}
      {extras}
    </div>
  );
});
