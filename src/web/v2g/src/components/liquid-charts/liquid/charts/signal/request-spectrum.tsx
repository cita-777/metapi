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
import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import {
  ChartFrame,
  ChartState,
  ChartTooltip,
  easeOut,
  Figure,
  FocusMarker,
  formatValue,
  mutedText,
  placeTooltip,
  useActive,
  useChartFrame,
  type Insets,
  type Theme,
  type ValueFormat,
} from "@/components/liquid-charts/liquid/core";
import {
  DEFAULT_SCALE,
  latencyPosition,
  packDensity,
  spectrumTicks,
  type LatencyScale,
  type SpectrumBucket,
} from "./spectrum-data";
import { useEffect, useLayoutEffect, useMemo, useRef, type ReactNode } from "react";
import { createSpectrumRenderer, type SpectrumScene } from "./spectrum-renderer";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { chartPresence } from "@/components/liquid-charts/liquid/core/presence";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import "@/components/liquid-charts/liquid/core/type.css";
import { LiquidCredit } from "@/components/liquid-charts/liquid/credit";
import "./spectrum.css";
const roles = cssModule(undefined, "lc-type-");
const styles = cssModule(undefined, "lc-spectrum-");

const INSETS: Insets = { left: 54, right: 18, top: 22, bottom: 30 };
const TILE_INSETS: Insets = { left: 6, right: 6, top: 8, bottom: 8 };
/** Tiles drop the axes and keep a small margin for the glow. */
export const spectrumInsets = (density: "tile" | "standard" | "hero" = "standard") =>
  density === "tile" ? TILE_INSETS : INSETS;

/** Something that happened at a moment: a deploy, a rollback, a config change. */
export type SpectrumEvent = { at: number; label: string; tone?: "neutral" | "good" | "bad" };
/** "12 ms", "1.2 s". */
export function formatLatency(ms: number) {
  if (ms >= 1000) return `${(ms / 1000).toFixed(ms >= 10000 ? 0 : 1)} s`;
  return `${ms >= 10 ? Math.round(ms) : ms.toFixed(1)} ms`;
}
const latencyTick = (ms: number) => (ms >= 1000 ? `${ms / 1000}s` : `${ms}ms`);

/** How the chart writes its values: latency by default, else the given format. A value comes
 * apart into its figure and its unit, which the tooltip sets quieter. */
function valueWriter(format: ValueFormat | undefined) {
  if (!format)
    return {
      text: formatLatency,
      tick: latencyTick,
      parts: (v: number) => formatLatency(v).split(" ") as [string, string?],
    };
  const text = (v: number) => formatValue(v, format);
  return { text, tick: text, parts: (v: number) => [text(v)] as [string, string?] };
}
type Writer = ReturnType<typeof valueWriter>;
const capital = (word: string) => word.charAt(0).toUpperCase() + word.slice(1);

/** The plot geometry for a frame size: where each bucket's needle sits, and where a latency sits. */
export function spectrumGeometry(
  width: number,
  height: number,
  count: number,
  scale: LatencyScale,
  insets: Insets = INSETS,
) {
  const { left, right, top, bottom } = insets;
  const plotW = Math.max(1, width - left - right),
    plotH = Math.max(1, height - top - bottom);
  const pitch = plotW / Math.max(count - 1, 1);
  return {
    pitch,
    x: (bucket: number) => left + bucket * pitch,
    y: (ms: number) => height - bottom - latencyPosition(ms, scale) * plotH,
    bucketAt: (px: number) =>
      count ? Math.max(0, Math.min(count - 1, Math.round((px - left) / pitch))) : null,
  };
}

/** Per-bucket shape for the renderer: fastest, slowest and median positions, and error share. */
export function spectrumMeta(buckets: readonly SpectrumBucket[], scale: LatencyScale) {
  const meta = new Float32Array(buckets.length * 4);
  buckets.forEach((bucket, i) => {
    meta[i * 4] = bucket.count ? latencyPosition(bucket.min, scale) : 0;
    meta[i * 4 + 1] = bucket.count ? latencyPosition(bucket.max, scale) : 0;
    meta[i * 4 + 2] = bucket.count ? latencyPosition(bucket.p50, scale) : 0;
    meta[i * 4 + 3] = bucket.count ? bucket.errors / bucket.count : 0;
  });
  return meta;
}

function LatencyAxis({
  scale,
  count,
  insets,
  write,
}: {
  scale: LatencyScale;
  count: number;
  insets: Insets;
  write: Writer;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = spectrumGeometry(size.width, size.height, count, scale, insets);
  return (
    <>
      {spectrumTicks(scale, size.height - insets.top - insets.bottom).map((v) => (
        <span key={v} className={styles.gridline} style={{ top: g.y(v) }} aria-hidden="true">
          <span className={`${styles.tick} ${roles.micro}`}>{write.tick(v)}</span>
        </span>
      ))}
    </>
  );
}

function TimeAxis({
  data,
  format,
  insets,
}: {
  data: readonly SpectrumBucket[];
  format: (bucket: SpectrumBucket) => string;
  insets: Insets;
}) {
  const { size, active } = useChartFrame();
  if (!size.width || !data.length) return null;
  const g = spectrumGeometry(size.width, size.height, data.length, DEFAULT_SCALE, insets);
  const every = Math.max(1, Math.ceil(data.length / Math.max(2, Math.floor(size.width / 110))));
  return (
    <div className={styles.times} aria-hidden="true">
      {data.map((bucket, i) =>
        i === active ||
        (i % every === 0 && (active === null || Math.abs(g.x(i) - g.x(active)) > 64)) ? (
          <span
            key={bucket.start}
            className={`${styles.time} ${roles.micro}`}
            data-active={i === active}
            style={{ left: g.x(i) }}
          >
            {format(bucket)}
          </span>
        ) : null,
      )}
    </div>
  );
}

function TargetLine({
  target,
  scale,
  count,
  insets,
  name,
  write,
}: {
  target: number;
  scale: LatencyScale;
  count: number;
  insets: Insets;
  name: string;
  write: Writer;
}) {
  const { size } = useChartFrame();
  if (!size.width) return null;
  const g = spectrumGeometry(size.width, size.height, count, scale, insets);
  return (
    <span className={styles.target} style={{ top: g.y(target) }} aria-hidden="true">
      <span className={`${styles.targetLabel} ${roles.micro}`}>
        {name} {write.text(target)}
      </span>
    </span>
  );
}

/** Moments that explain the light: a deploy, a rollback. A hairline at the bucket nearest each
 * event, and a small label at the top; flat, like the axes. */
function EventMarks({
  events,
  data,
  insets,
}: {
  events: readonly SpectrumEvent[];
  data: readonly SpectrumBucket[];
  insets: Insets;
}) {
  const { size } = useChartFrame();
  if (!size.width || data.length < 2) return null;
  const g = spectrumGeometry(size.width, size.height, data.length, DEFAULT_SCALE, insets);
  const width = data[1].start - data[0].start;
  return (
    <>
      {events.map((event) => {
        const index = Math.round((event.at - data[0].start) / width);
        if (index < 0 || index >= data.length) return null;
        return (
          <span
            key={`${event.at}-${event.label}`}
            className={styles.event}
            data-tone={event.tone ?? "neutral"}
            style={{ left: g.x(index) }}
            aria-hidden="true"
          >
            <span className={`${styles.eventLabel} ${roles.micro}`}>{event.label}</span>
          </span>
        );
      })}
    </>
  );
}

/**
 * Request latency over time as light: one needle per time bucket, from its fastest request to its
 * slowest, glowing brightest where most requests landed. Colour runs cool to hot along latency
 * (hot at `target`), errors light the slow tip, and busy or slow stretches bloom. With `live`,
 * new buckets slide in from the right. Emissive rather than glass, so colours stay exact.
 * Any measure spread across a log scale draws the same way (payments by size, files by weight):
 * `format` writes its values and `unit` names what each bucket counts.
 */
export function RequestSpectrum({
  data,
  scale = DEFAULT_SCALE,
  target,
  live = false,
  events = [],
  theme: themeProp,
  density = "standard",
  height = density === "tile" ? 96 : 300,
  active: controlled,
  onActiveChange,
  formatTime = (bucket) =>
    new Date(bucket.start).toLocaleTimeString("en-GB", {
      hour: "2-digit",
      minute: "2-digit",
      timeZone: "UTC",
    }),
  loading = false,
  empty,
  error,
  replay = 0,
  format,
  unit = { one: "request", many: "requests" },
  errorUnit = { one: "error", many: "errors" },
  targetLabel = "Target",
  label,
  describe,
  className,
}: {
  data: readonly SpectrumBucket[];
  scale?: LatencyScale;
  /** The latency target (SLO), ms: colour is fully hot from here, and a quiet line marks it. */
  target?: number;
  live?: boolean;
  events?: readonly SpectrumEvent[];
  /** Light or dark. Without one, the page's: `data-theme` or a `dark` class on `<html>`, else the system setting. @default the page's */
  theme?: Theme;
  /** `tile` drops the axes, labels and tooltip for small multiples. */
  density?: "tile" | "standard" | "hero";
  height?: number;
  active?: number | null;
  onActiveChange?: (index: number | null) => void;
  formatTime?: (bucket: SpectrumBucket) => string;
  loading?: boolean;
  empty?: ReactNode;
  error?: ReactNode;
  replay?: number;
  /** How the measured values are written: on the axis, the target and in the tooltip and table.
   * Default latency, in ms and s. */
  format?: ValueFormat;
  /** What each bucket counts. Default requests. */
  unit?: { one: string; many: string };
  /** What a failure is called. Default errors. */
  errorUnit?: { one: string; many: string };
  targetLabel?: string;
  label: string;
  describe?: (index: number) => string;
  className?: string;
}) {
  const words = useChartWords();
  const theme = usePageTheme(themeProp);
  const write = valueWriter(format);
  const [active, setActive] = useActive(controlled, onActiveChange);
  const plot = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const tip = useRef<HTMLDivElement>(null);
  const tile = density === "tile";
  const insets = spectrumInsets(density);
  const { data: densities } = useMemo(() => packDensity(data, scale), [data, scale]);
  const meta = useMemo(() => spectrumMeta(data, scale), [data, scale]);
  // Colour turns from cool to hot between the window's typical median and the target.
  const cool = useMemo(() => {
    const medians = data
      .filter((b) => b.count)
      .map((b) => b.p50)
      .sort((a, b) => a - b);
    // A little below the typical median, so the busy core is blue and colour climbs from there.
    return latencyPosition(
      (medians[Math.floor(medians.length / 2)] ?? scale.min * 10) * 0.6,
      scale,
    );
  }, [data, scale]);
  const hot = target ? latencyPosition(target, scale) : Math.min(1, cool + 0.35);
  const live$ = useRef({
    theme,
    densities,
    meta,
    active,
    cool,
    hot,
    insets,
    wake: () => {},
  });
  const firstStart = data[0]?.start ?? 0;
  const pitchMs = data.length > 1 ? data[1].start - data[0].start : 1;
  const shift = useRef({ start: firstStart, from: 0, at: 0 });

  // When live data moves on by k buckets, slide from where the needles were (before the next
  // frame reads it).
  useLayoutEffect(() => {
    const was = shift.current.start;
    if (!live || firstStart === was || pitchMs <= 0) return;
    const k = (firstStart - was) / pitchMs;
    shift.current = { start: firstStart, from: -Math.min(k, 3), at: performance.now() };
  }, [live, firstStart, pitchMs]);

  useEffect(() => {
    Object.assign(live$.current, { theme, densities, meta, active, cool, hot, insets });
    live$.current.wake();
  });

  useEffect(() => {
    const surface = canvas.current,
      root = plot.current;
    if (!surface || !root) return;
    const renderer = createSpectrumRenderer(surface);
    const flat = renderer ? null : surface.getContext("2d");
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const shared = live$.current;
    let width = 0,
      height = 0,
      raf = 0;
    // Drawn only near the screen, looping only on it; the needles grow in once the chart is a third
    // in view, on a clock held while it is away.
    const presence = chartPresence(root, () => wake(), { redraw });
    const started = presence.clock(performance.now());
    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      width = Math.round(r.width);
      height = Math.round(r.height);
      if (renderer) renderer.resize(width, height);
      else {
        const ratio = pixelRatio(2);
        surface.width = width * ratio;
        surface.height = height * ratio;
        surface.style.width = `${width}px`;
        surface.style.height = `${height}px`;
      }
      // Redrawn at once: the resize cleared the canvas, and a frame later would show it blank.
      redraw();
    });
    observer.observe(root);
    function step(frameTime: number) {
      raf = 0;
      if (!width || !height || !presence.active) return;
      const now = presence.clock(frameTime);
      // A settled frame (print, export) shows every needle whole.
      const still = reduced || presence.settling;
      const reveal = still ? 1 : easeOut((now - started - 150) / 1000);
      // A live slide runs on the page's own clock, so it is over by the time the chart is back.
      const slide = still ? 1 : easeOut((frameTime - shift.current.at) / 700);
      const scroll = shift.current.from * (1 - slide);
      const count = shared.meta.length / 4;
      const scene: SpectrumScene = {
        theme: shared.theme,
        plot: {
          left: shared.insets.left,
          top: shared.insets.top,
          right: width - shared.insets.right,
          bottom: height - shared.insets.bottom,
        },
        count,
        bins: scale.bins,
        density: shared.densities,
        meta: shared.meta,
        scroll,
        active: shared.active,
        reveal,
        cool: shared.cool,
        hot: shared.hot,
      };
      if (renderer) renderer.draw(scene);
      else if (flat) drawFlat(flat, scene, width, height);
      if ((reveal < 1 || slide < 1) && presence.running) raf = requestAnimationFrame(step);
    }
    function wake() {
      if (!raf) raf = requestAnimationFrame(step);
    }
    /** Draws a frame now: after a resize, and for print and export. */
    function redraw() {
      cancelAnimationFrame(raf);
      raf = 0;
      step(performance.now());
    }
    shared.wake = wake;
    wake();
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      presence.stop();
      renderer?.destroy();
      shared.wake = () => {};
    };
    // The renderer lives as long as the canvas; data and state reach it through `live$`.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [replay]);

  useEffect(() => {
    const root = plot.current;
    if (!tip.current || !root || active === null || !data[active]) return;
    const r = root.getBoundingClientRect();
    const g = spectrumGeometry(r.width, r.height, data.length, scale, insets);
    const bucket = data[active];
    placeTooltip(
      tip.current,
      {
        left: g.x(active) - 3,
        right: g.x(active) + 3,
        top: g.y(bucket.max),
        bottom: g.y(bucket.min),
      },
      { left: 4, top: 4, right: r.width - 4, bottom: r.height - insets.bottom },
    );
  }, [active, data, scale, insets]);

  const focused = active !== null ? data[active] : undefined;
  const say = (i: number) => {
    const b = data[i];
    return `${formatTime(b)}: ${b.count.toLocaleString("en-US")} ${b.count === 1 ? unit.one : unit.many}, median ${write.text(b.p50)}, 99th percentile ${write.text(b.p99)}, ${b.errors} ${b.errors === 1 ? errorUnit.one : errorUnit.many}.`;
  };
  return (
    <ChartFrame
      credit={<LiquidCredit />}
      theme={theme}
      height={height}
      insets={insets}
      count={data.length}
      active={active}
      onActiveChange={setActive}
      plotRef={plot}
      pick={(x, _, size) =>
        spectrumGeometry(size.width, size.height, data.length, scale, insets).bucketAt(x)
      }
      label={label}
      describe={describe ?? say}
      table={{
        caption: label,
        columns: [words.time, capital(unit.many), words.median, words.p95, words.p99, capital(errorUnit.many)],
        rows: data.map((b) => [
          formatTime(b),
          b.count,
          write.text(b.p50),
          write.text(b.p95),
          write.text(b.p99),
          b.errors,
        ]),
      }}
      className={`${styles.frame} ${className ?? ""}`}
    >
      {!tile && <LatencyAxis scale={scale} count={data.length} insets={insets} write={write} />}
      {!tile && target && (
        <TargetLine
          target={target}
          scale={scale}
          count={data.length}
          insets={insets}
          name={targetLabel}
          write={write}
        />
      )}
      {!tile && events.length > 0 && <EventMarks events={events} data={data} insets={insets} />}
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
      {!tile && <TimeAxis data={data} format={formatTime} insets={insets} />}
      {loading ? (
        <ChartState kind="loading" />
      ) : error ? (
        <ChartState kind="error" message={error} />
      ) : !data.length ? (
        <ChartState kind="empty" message={empty} />
      ) : null}
      {focused && !tile && (
        <ChartTooltip
          ref={tip}
          title={formatTime(focused)}
          rows={[
            {
              label: capital(unit.many),
              color: "#8f7cff",
              value: <Figure value={focused.count} kind="number" className={roles.figureS} />,
            },
            ...(
              [
                [words.median, focused.p50],
                [words.p95, focused.p95],
                [words.p99, focused.p99],
              ] as const
            ).map(([name, ms]) => ({
              label: name,
              color: ms > (target ?? Infinity) ? "#ff5aa8" : "#5b7cff",
              muted: name !== words.p99,
              value: (
                <span className={roles.figureS}>
                  {write.parts(ms)[0]}
                  {write.parts(ms)[1] ? (
                    <span className={mutedText}> {write.parts(ms)[1]}</span>
                  ) : null}
                </span>
              ),
            })),
            {
              label: capital(errorUnit.many),
              color: "#ff6b7d",
              muted: !focused.errors,
              value: (
                <span className={roles.figureS}>
                  {focused.errors}
                  <span className={mutedText}>
                    {" "}
                    · {((focused.errors / Math.max(focused.count, 1)) * 100).toFixed(2)}%
                  </span>
                </span>
              ),
            },
          ]}
        />
      )}
      {live && !tile && (
        <span className={`${styles.live} ${roles.micro}`}>
          {/* The newest value's breathing black hole, the only round mark there is. */}
          <span className={styles.liveMark} aria-hidden="true">
            <FocusMarker x={5} y={5} colour="#ff5aa8" variant="latest" />
          </span>
          Live
        </span>
      )}
    </ChartFrame>
  );
}

/** Without WebGL: the same needles as plain gradient strokes. */
function drawFlat(
  ctx: CanvasRenderingContext2D,
  scene: SpectrumScene,
  width: number,
  height: number,
) {
  const ratio = ctx.canvas.width / Math.max(width, 1);
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, width, height);
  const { plot, count } = scene;
  const plotH = plot.bottom - plot.top;
  const pitch = (plot.right - plot.left) / Math.max(count - 1, 1);
  const light = scene.theme === "light";
  for (let i = 0; i < count; i++) {
    const lo = scene.meta[i * 4],
      hi = scene.meta[i * 4 + 1];
    if (hi <= lo) continue;
    const x = plot.left + (i - (scene.scroll ?? 0)) * pitch;
    const top = plot.bottom - hi * plotH,
      bottom = plot.bottom - lo * plotH;
    const gradient = ctx.createLinearGradient(0, bottom, 0, top);
    gradient.addColorStop(0, light ? "rgb(51 97 235 / 0.9)" : "rgb(72 120 255 / 0.9)");
    gradient.addColorStop(1, light ? "rgb(230 51 133 / 0.9)" : "rgb(255 82 168 / 0.9)");
    ctx.strokeStyle = gradient;
    ctx.globalAlpha =
      scene.active === null || scene.active === undefined || scene.active === i ? 1 : 0.4;
    ctx.lineWidth = Math.min(pitch * 0.5, 2.5);
    ctx.beginPath();
    ctx.moveTo(x, bottom);
    ctx.lineTo(x, top);
    ctx.stroke();
  }
  ctx.globalAlpha = 1;
}
