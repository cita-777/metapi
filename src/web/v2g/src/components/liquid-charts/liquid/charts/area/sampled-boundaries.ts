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
import { LIQUID_LAYERS } from "@/components/liquid-charts/liquid/pour/liquid-renderer";
import { Springs } from "@/components/liquid-charts/liquid/pour/liquid-motion";
import type { Rect } from "@/components/liquid-charts/liquid/core/geometry";
import { monotoneCurve, sampleCurve } from "./layout";

/** A finite filled run, in value coordinates. Repeated x positions retain
 * vertical step edges; separate runs retain exact null-gap endpoints. */
export type AreaSampledRun = {
  /** Positions across the plot, normalized to [0, 1]. */
  xs: readonly number[];
  tops: readonly (readonly number[])[];
  baselines: readonly (readonly number[])[];
};

/** Explicit material geometry, independent of the original data/motion anchors.
 * Values use the chart's domain. This input does not infer a curve or a stack. */
export type AreaSampledInput = {
  anchors: readonly number[];
  tops: readonly (readonly number[])[];
  baselines: readonly (readonly number[])[];
  runs: readonly AreaSampledRun[];
};

export function sampledAreaIssue(input: AreaSampledInput): string | null {
  const layers = input.tops.length;
  if (!layers || input.baselines.length !== layers || input.anchors.length < 2)
    return "Sampled Area needs original anchors and paired layer boundaries.";
  if (layers > LIQUID_LAYERS) return "Sampled Area exceeds the native layer limit.";
  if (
    input.anchors.some(
      (x, i) => !Number.isFinite(x) || x < 0 || x > 1 || (i > 0 && x <= input.anchors[i - 1]),
    )
  )
    return "Sampled Area anchors must increase within the plot.";
  if (
    [...input.tops, ...input.baselines].some(
      (row) =>
        row.length !== input.anchors.length ||
        row.some((y) => !Number.isFinite(y) && !Number.isNaN(y)),
    )
  )
    return "Sampled Area anchor rows must match their positions; NaN represents a gap.";
  let end = -Infinity;
  if (!input.runs.length) return "Sampled Area needs at least one finite run.";
  for (const run of input.runs) {
    if (
      run.xs.length < 2 ||
      run.xs[0] <= end ||
      run.tops.length !== layers ||
      run.baselines.length !== layers
    )
      return "Sampled Area runs must be disjoint and retain every layer.";
    if (
      run.xs.some((x, i) => !Number.isFinite(x) || x < 0 || x > 1 || (i > 0 && x < run.xs[i - 1]))
    )
      return "Sampled Area run positions must not go backwards.";
    if (
      [...run.tops, ...run.baselines].some(
        (row) => row.length !== run.xs.length || row.some((y) => !Number.isFinite(y)),
      )
    )
      return "Sampled Area runs need finite, paired boundary values.";
    if (run.xs[run.xs.length - 1] <= run.xs[0]) return "Sampled Area runs need positive width.";
    if (
      layers > 1 &&
      run.tops.some((row, k) =>
        row.some(
          (y, i) =>
            y < run.baselines[k][i] ||
            (k > 0 &&
              Math.abs(run.baselines[k][i] - run.tops[k - 1][i]) >
                1e-9 * Math.max(1, Math.abs(y), Math.abs(run.baselines[k][i]))),
        ),
      )
    )
      return "Sampled Area layers must share adjacent positive interfaces; signed boundaries use one layer.";
    end = run.xs[run.xs.length - 1];
  }
  return null;
}

/** The legacy surface policy remains the same monotone curve and uniform grid. */
export function legacyAreaSurface(
  xs: readonly number[],
  values: readonly number[],
  valueY: (value: number) => number,
  from: number,
  to: number,
  count: number,
  into?: Float32Array,
) {
  return sampleCurve(monotoneCurve(xs, values.map(valueY)), from, to, count, into);
}

/** Right-continuous lookup, with exact run endpoints and no interpolation over NaN.
 * The optional renderer abscissae use the same piecewise-linear reconstruction. */
export function sampledBoundaryAt(
  xs: ArrayLike<number>,
  values: ArrayLike<number>,
  x: number,
  side: "left" | "right" = "right",
): number {
  const n = Math.min(xs.length, values.length);
  if (!n || x < xs[0] || x > xs[n - 1]) return NaN;
  let lo = 0,
    hi = n;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid] < x || (side === "right" && xs[mid] === x)) lo = mid + 1;
    else hi = mid;
  }
  if (side === "left" && lo < n && xs[lo] === x) return values[lo];
  const i = Math.max(0, lo - 1);
  if (x === xs[i] || i === n - 1) return values[i];
  if (!Number.isFinite(values[i]) || !Number.isFinite(values[i + 1])) return NaN;
  const t = (x - xs[i]) / (xs[i + 1] - xs[i]);
  return values[i] + (values[i + 1] - values[i]) * t;
}

/** At a vertical edge either vertex may be an original semantic point. */
export function sampledAnchorAt(
  xs: ArrayLike<number>,
  values: ArrayLike<number>,
  x: number,
  target: number,
) {
  let lo = 0,
    hi = xs.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (xs[mid] < x) lo = mid + 1;
    else hi = mid;
  }
  let best = sampledBoundaryAt(xs, values, x);
  for (let i = lo; i < xs.length && xs[i] === x; i++)
    if (
      Number.isFinite(values[i]) &&
      (!Number.isFinite(best) || Math.abs(values[i] - target) < Math.abs(best - target))
    )
      best = values[i];
  return best;
}

function motionOffset(xs: readonly number[], delta: readonly number[], x: number) {
  const at = Math.max(xs[0], Math.min(xs[xs.length - 1], x));
  const value = sampledBoundaryAt(xs, delta, at);
  return Number.isFinite(value) ? value : 0;
}

export type AreaSampledFrame = {
  xs: number[];
  tops: Float32Array[];
  baselines: Float32Array[];
};

/** Original-point Springs drive displacement; dense material vertices are never
 * spring or ripple anchors. At rest the supplied boundaries are reproduced. */
export function sampledAreaFrame(
  input: AreaSampledInput,
  plot: Rect,
  valueY: (value: number) => number,
  currentTops: readonly (readonly number[])[] = input.tops,
  currentBaselines: readonly (readonly number[])[] = input.baselines,
): AreaSampledFrame {
  const xs: number[] = [];
  const tops: number[][] = input.tops.map(() => []);
  const baselines: number[][] = input.tops.map(() => []);
  const topDelta = input.tops.map((row, k) => row.map((v, i) => currentTops[k][i] - v));
  const baseDelta = input.baselines.map((row, k) => row.map((v, i) => currentBaselines[k][i] - v));
  input.runs.forEach((run, r) => {
    if (r) {
      const previous = input.runs[r - 1];
      xs.push(
        plot.left +
          ((previous.xs[previous.xs.length - 1] + run.xs[0]) / 2) * (plot.right - plot.left),
      );
      tops.forEach((row) => row.push(NaN));
      baselines.forEach((row) => row.push(NaN));
    }
    run.xs.forEach((x, i) => {
      xs.push(plot.left + x * (plot.right - plot.left));
      for (let k = 0; k < tops.length; k++) {
        tops[k].push(valueY(run.tops[k][i] + motionOffset(input.anchors, topDelta[k], x)));
        baselines[k].push(
          valueY(run.baselines[k][i] + motionOffset(input.anchors, baseDelta[k], x)),
        );
      }
    });
  });
  return {
    xs,
    tops: tops.map((row) => new Float32Array(row)),
    baselines: baselines.map((row) => new Float32Array(row)),
  };
}

/** A single native spring carries the residual change of curve between original
 * anchors. Dense vertices never become independent springs. Keeping the last
 * value-space frame also permits interruption by another update without a jump. */
export class SampledAreaMotion {
  private input: AreaSampledInput | null = null;
  private previous: AreaSampledFrame | null = null;
  private residual: { tops: Float32Array[]; baselines: Float32Array[] } | null = null;
  private blend = new Springs();
  moving = false;

  frame(
    input: AreaSampledInput,
    plot: Rect,
    valueY: (value: number) => number,
    tops: readonly (readonly number[])[],
    baselines: readonly (readonly number[])[],
    dt: number,
    still: boolean,
  ) {
    const unit = sampledAreaFrame(
      input,
      { left: 0, right: 1, top: 0, bottom: 1 },
      (v) => v,
      tops,
      baselines,
    );
    if (input !== this.input) {
      const previous = this.previous;
      this.residual = previous
        ? {
            tops: unit.tops.map((row, k) =>
              row.map((v, i) => {
                const before =
                  previous.tops[k] &&
                  sampledBoundaryAt(
                    previous.xs,
                    previous.tops[k],
                    unit.xs[i],
                    unit.xs[i] === unit.xs[i + 1] ? "left" : "right",
                  );
                return Number.isFinite(before) && Number.isFinite(v) ? before! - v : 0;
              }),
            ),
            baselines: unit.baselines.map((row, k) =>
              row.map((v, i) => {
                const before =
                  previous.baselines[k] &&
                  sampledBoundaryAt(
                    previous.xs,
                    previous.baselines[k],
                    unit.xs[i],
                    unit.xs[i] === unit.xs[i + 1] ? "left" : "right",
                  );
                return Number.isFinite(before) && Number.isFinite(v) ? before! - v : 0;
              }),
            ),
          }
        : null;
      this.blend.set([[previous ? 1 : 0]]);
      this.blend.settle();
      this.blend.set([[0]]);
      this.input = input;
    }
    if (still) this.blend.settle();
    this.moving = !still && this.blend.step(dt, 1);
    const amount = this.blend.values[0]?.[0] ?? 0;
    if (this.residual && amount) {
      for (let k = 0; k < unit.tops.length; k++)
        for (let i = 0; i < unit.xs.length; i++) {
          unit.tops[k][i] += this.residual.tops[k][i] * amount;
          unit.baselines[k][i] += this.residual.baselines[k][i] * amount;
        }
    }
    this.previous = unit;
    return {
      xs: unit.xs.map((x) => plot.left + x * (plot.right - plot.left)),
      tops: unit.tops.map((row) => row.map(valueY)),
      baselines: unit.baselines.map((row) => row.map(valueY)),
    };
  }
}

/** Explicit polylines keep step edges and run ends; no smoothing or grid shift. */
export function sampledBoundaryPath(
  xs: readonly number[],
  ys: ArrayLike<number>,
  limit = Infinity,
) {
  let path = "",
    open = false;
  for (let i = 0; i < xs.length; i++) {
    if (!Number.isFinite(ys[i])) {
      open = false;
      continue;
    }
    if (xs[i] > limit) {
      if (open && i > 0 && xs[i - 1] < limit) {
        const y = sampledBoundaryAt(xs, ys, limit);
        if (Number.isFinite(y)) path += `L${limit} ${y}`;
      }
      break;
    }
    path += `${open ? "L" : "M"}${xs[i]} ${ys[i]}`;
    open = true;
  }
  return path;
}

export function sampledBandPath(
  xs: readonly number[],
  upper: ArrayLike<number>,
  lower: ArrayLike<number>,
  limit = Infinity,
) {
  let path = "";
  let run: number[] = [];
  const flush = () => {
    if (!run.length) return;
    const last = run[run.length - 1];
    const cut =
      xs[last] < limit &&
      last + 1 < xs.length &&
      xs[last + 1] > limit &&
      Number.isFinite(upper[last + 1]) &&
      Number.isFinite(lower[last + 1]);
    if (run.length < 2 && !cut) {
      run = [];
      return;
    }
    path += run.map((i, j) => `${j ? "L" : "M"}${xs[i]} ${upper[i]}`).join("");
    if (cut)
      path += `L${limit} ${sampledBoundaryAt(xs, upper, limit)}L${limit} ${sampledBoundaryAt(xs, lower, limit)}`;
    path +=
      [...run]
        .reverse()
        .map((i) => `L${xs[i]} ${lower[i]}`)
        .join("") + "Z";
    run = [];
  };
  for (let i = 0; i < xs.length; i++) {
    if (xs[i] > limit) break;
    if (Number.isFinite(upper[i]) && Number.isFinite(lower[i])) run.push(i);
    else flush();
  }
  flush();
  return path;
}
