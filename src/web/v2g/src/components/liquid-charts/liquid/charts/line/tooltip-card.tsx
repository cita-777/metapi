"use client";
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

import {
  ChartTooltip,
  Delta,
  TooltipFoot,
  mutedText,
  type TooltipRow,
} from "@/components/liquid-charts/liquid/core";
import { changeAgainst, crosshairOrder, formatValue, type LineFormat, type Value } from "./layout";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import type { LineEvent, LineTooltip } from "./line-chart";
import type { CSSProperties, ReactNode, Ref } from "react";
import "./line-chart.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-line-chart-");

export const plainLineText = (node: ReactNode, fallback: string) =>
  typeof node === "string" || typeof node === "number" ? String(node) : fallback;

export function lineTooltipValue(
  value: Value,
  fmt: (value: number, className?: string) => ReactNode,
  quiet = false,
) {
  return value === null ? (
    <span className={`${styles.gap} ${roles.caption}`}>No data</span>
  ) : (
    fmt(value, quiet ? `${roles.figureS} ${mutedText}` : roles.figureS)
  );
}

/* ——— Tooltip: single (one line) and crosshair (every line, the focused one first) ——— */

export function LineTooltipCard({
  tipRef,
  variant,
  index,
  title,
  visible,
  focusKey,
  lead,
  valuesOf,
  seriesName,
  colourOf,
  compare,
  compareValues,
  compareColour,
  bandValues,
  forecast,
  moments,
  format,
  fmt,
  guess = null,
  content,
}: {
  tipRef: Ref<HTMLDivElement>;
  variant: LineTooltip;
  index: number;
  title: ReactNode;
  visible: readonly string[];
  focusKey: string | null;
  lead: string;
  valuesOf: (key: string) => readonly Value[];
  seriesName: (key: string) => ReactNode;
  colourOf: (key: string) => string;
  compare?: string;
  compareValues: readonly Value[] | null;
  compareColour: string;
  bandValues: readonly {
    band: { label?: string };
    owner: string;
    lower: readonly Value[];
    upper: readonly Value[];
  }[];
  forecast: boolean;
  /** Events at this point (a deploy), named in the foot. */
  moments: readonly LineEvent[];
  format: LineFormat;
  fmt: (value: number, className?: string) => ReactNode;
  /** The reader's guess here (draw your guess), shown after the reveal. */
  guess?: number | null;
  /** Preserve an embedding host's explicit formatter without changing native row policy. */
  content?: (key: string, value: Value, quiet: boolean) => ReactNode;
}) {
  const valueAt = (key: string) => valuesOf(key)[index] ?? null;
  const order =
    variant === "crosshair"
      ? crosshairOrder(visible.map(valueAt), focusKey ? visible.indexOf(focusKey) : null).map(
          (s) => visible[s],
        )
      : [lead];
  const rows: TooltipRow[] = order.map((key) => {
    const value = valueAt(key);
    const quiet = variant === "crosshair" && focusKey !== null && key !== focusKey;
    return {
      label: seriesName(key),
      color: colourOf(key),
      muted: quiet,
      value: content ? content(key, value, quiet) : lineTooltipValue(value, fmt, quiet),
    };
  });
  if (guess !== null)
    rows.push({
      label: "Your guess",
      color: colourOf(lead),
      muted: true,
      value: fmt(guess, `${roles.figureS} ${mutedText}`),
    });
  const foot: ReactNode[] = [];
  for (const b of bandValues) {
    if (!order.includes(b.owner) || (variant === "crosshair" && b.owner !== (focusKey ?? lead)))
      continue;
    const lo = b.lower[index],
      hi = b.upper[index];
    if (lo === null || hi === null) continue;
    rows.push({
      label: b.band.label ?? "Range",
      color: colourOf(b.owner),
      muted: true,
      value: (
        <span className={`${styles.range} ${roles.caption}`}>
          {fmt(lo, `${roles.caption} ${mutedText}`)}–{fmt(hi, `${roles.caption} ${mutedText}`)}
        </span>
      ),
    });
  }
  const before = compareValues ? compareValues[index] : null;
  if (compare && before !== null && before !== undefined) {
    rows.push({
      label: seriesName(compare),
      color: compareColour,
      muted: true,
      value: fmt(before, `${roles.figureS} ${mutedText}`),
    });
    const change = changeAgainst(valueAt(lead), before, format);
    if (change)
      foot.push(
        <Delta key="delta" value={change.value}>
          {`${change.text} vs ${plainLineText(seriesName(compare), "before")}`}
        </Delta>,
      );
  }
  for (const moment of moments)
    foot.push(
      <span key={`event-${moment.label}`} className={`${styles.note} ${roles.caption}`}>
        <span className={styles.moment} data-tone={moment.tone ?? "neutral"} aria-hidden="true" />
        {moment.label}
      </span>,
    );
  if (forecast)
    foot.push(
      <span
        key="forecast"
        className={`${styles.note} ${roles.caption}`}
        style={{ "--series": colourOf(lead) } as CSSProperties}
      >
        <span className={styles.dash} aria-hidden="true" />
        Forecast
      </span>,
    );
  if (variant === "crosshair" && order.length > 3 && !forecast) {
    const values = order.map(valueAt).filter((v): v is number => v !== null);
    if (values.length > 3) {
      const spread = Math.max(...values) - Math.min(...values);
      foot.push(
        <TooltipFoot key="spread">
          Spread {formatValue(spread, { ...format, signed: false })}
        </TooltipFoot>,
      );
    }
  }
  return (
    <ChartTooltip
      ref={tipRef}
      title={title}
      rows={rows}
      footer={foot.length ? <>{foot}</> : undefined}
    />
  );
}
