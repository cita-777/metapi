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
import { clamp } from "@/components/liquid-charts/liquid/core/geometry";
/**
 * Request spectrum data: per time bucket, how many requests landed at each latency.
 *
 * Latency is binned on a log scale (fast requests spread out, slow ones compress), so one
 * needle per bucket can show the whole distribution: where most requests sit, and how far the
 * tail reaches. Pure functions only, so the layout can be tested and the renderer stays dumb.
 */

export type LatencyScale = { min: number; max: number; bins: number };
/** 2 ms to 8 s across 48 bins: about 18% per bin. */
export const DEFAULT_SCALE: LatencyScale = { min: 2, max: 8000, bins: 48 };

export type SpectrumBucket = {
  /** Bucket start, epoch ms. */
  start: number;
  count: number;
  errors: number;
  /** Requests per latency bin, length `scale.bins`. */
  histogram: readonly number[];
  p50: number;
  p95: number;
  p99: number;
  /** Fastest and slowest latency seen, ms (bin edges when built from a distribution). */
  min: number;
  max: number;
};

export type RequestSample = { time: number; latency: number; error?: boolean };

/** The scale's gridlines: 1 and 3 times each power of ten inside it (3 ms to 3 s by default). On a
 * plot `height` px tall that leaves less than `gap` px between them, the powers of ten alone, then
 * every other one, so the labels never sit on each other. */
export function spectrumTicks(scale: LatencyScale, height = Infinity, gap = 16) {
  const decade = height / Math.log10(scale.max / scale.min);
  const steps = decade * Math.log10(3) >= gap ? [1, 3] : [1];
  const every = steps.length > 1 ? 1 : Math.max(1, Math.ceil(gap / decade));
  const ticks: number[] = [];
  for (let p = Math.floor(Math.log10(scale.min)); p <= Math.ceil(Math.log10(scale.max)); p++) {
    if (((p % every) + every) % every) continue;
    for (const m of steps) {
      const v = m * 10 ** p;
      if (v > scale.min && v < scale.max) ticks.push(v);
    }
  }
  return ticks;
}

/** The bin a latency falls in. */
export function binOf(latency: number, scale: LatencyScale = DEFAULT_SCALE): number {
  const t = Math.log(Math.max(latency, scale.min) / scale.min) / Math.log(scale.max / scale.min);
  return clamp(Math.floor(t * scale.bins), 0, scale.bins - 1);
}

/** A latency's position on the scale, 0 (fastest) to 1 (slowest). */
export function latencyPosition(latency: number, scale: LatencyScale = DEFAULT_SCALE): number {
  return clamp(
    Math.log(Math.max(latency, scale.min) / scale.min) / Math.log(scale.max / scale.min),
    0,
    1,
  );
}

/** The latency at a position on the scale. */
export function latencyAt(position: number, scale: LatencyScale = DEFAULT_SCALE): number {
  return scale.min * Math.pow(scale.max / scale.min, clamp(position, 0, 1));
}

/** The latency at the centre of a bin. */
export const binLatency = (bin: number, scale: LatencyScale = DEFAULT_SCALE) =>
  latencyAt((bin + 0.5) / scale.bins, scale);

/** The latency below which `q` of the requests fall, read from a histogram (log-interpolated
 * inside the bin). 0 for an empty histogram. */
export function histogramQuantile(
  histogram: readonly number[],
  q: number,
  scale: LatencyScale = DEFAULT_SCALE,
): number {
  const total = histogram.reduce((sum, n) => sum + n, 0);
  if (total <= 0) return 0;
  const goal = clamp(q, 0, 1) * total;
  let seen = 0;
  for (let bin = 0; bin < histogram.length; bin++) {
    const n = histogram[bin];
    if (n > 0 && seen + n >= goal) {
      const within = (goal - seen) / n;
      return latencyAt((bin + within) / scale.bins, scale);
    }
    seen += n;
  }
  return latencyAt(1, scale);
}

/** Buckets raw requests: `count` buckets of `width` ms from `start`. Requests outside are
 * ignored. Percentiles come from the exact latencies, not the bins. */
export function bucketize(
  requests: readonly RequestSample[],
  {
    start,
    width,
    count,
    scale = DEFAULT_SCALE,
  }: { start: number; width: number; count: number; scale?: LatencyScale },
): SpectrumBucket[] {
  const groups: number[][] = Array.from({ length: count }, () => []);
  const errors = new Array(count).fill(0);
  for (const request of requests) {
    const i = Math.floor((request.time - start) / width);
    if (i < 0 || i >= count) continue;
    groups[i].push(request.latency);
    if (request.error) errors[i]++;
  }
  return groups.map((latencies, i) => {
    const histogram = new Array(scale.bins).fill(0);
    for (const latency of latencies) histogram[binOf(latency, scale)]++;
    const sorted = [...latencies].sort((a, b) => a - b);
    const at = (q: number) =>
      sorted.length ? sorted[Math.min(sorted.length - 1, Math.floor(q * sorted.length))] : 0;
    return {
      start: start + i * width,
      count: sorted.length,
      errors: errors[i],
      histogram,
      p50: at(0.5),
      p95: at(0.95),
      p99: at(0.99),
      min: sorted[0] ?? 0,
      max: sorted[sorted.length - 1] ?? 0,
    };
  });
}

/** Densities for the renderer: buckets × bins, each the bin's count divided by the busiest bin
 * anywhere, so brightness compares across the whole window. */
export function packDensity(
  buckets: readonly SpectrumBucket[],
  scale: LatencyScale = DEFAULT_SCALE,
) {
  const data = new Float32Array(buckets.length * scale.bins);
  let peak = 0;
  for (const bucket of buckets) for (const n of bucket.histogram) peak = Math.max(peak, n);
  buckets.forEach((bucket, i) => {
    for (let bin = 0; bin < scale.bins; bin++)
      data[i * scale.bins + bin] = peak ? (bucket.histogram[bin] ?? 0) / peak : 0;
  });
  return { data, peak };
}

/* ——— Simulated traffic, for demos and tests ——— */

/** A small seeded random generator (mulberry32), so demos are the same on server and client. */
export function seeded(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const erf = (x: number) => {
  // Abramowitz–Stegun 7.1.26: plenty for binning.
  const s = Math.sign(x),
    t = 1 / (1 + 0.3275911 * Math.abs(x));
  const y =
    1 -
    ((((1.061405429 * t - 1.453152027) * t + 1.421413741) * t - 0.284496736) * t + 0.254829592) *
      t *
      Math.exp(-x * x);
  return s * y;
};
const lognormalCdf = (x: number, median: number, sigma: number) =>
  x <= 0 ? 0 : 0.5 * (1 + erf(Math.log(x / median) / (sigma * Math.SQRT2)));

export type Incident = {
  /** Bucket index where it starts, and how many buckets it lasts. */
  at: number;
  duration: number;
  /** Multiplies latency (2 = twice as slow at its peak). */
  slowdown: number;
  /** Share of requests failing at its peak. */
  errorRate: number;
};

/** Plausible API traffic as buckets, built from distributions rather than individual requests
 * (fast for thousands of buckets): a fast majority, a slow tail, a gentle wave in volume,
 * noise, and incidents that slow requests down and raise errors. */
export function simulateTraffic({
  seed = 7,
  count,
  start,
  width,
  rate = 900,
  median = 42,
  incidents = [],
  tail = { share: 0.09, factor: 6, spread: 0.7 },
  scale = DEFAULT_SCALE,
}: {
  seed?: number;
  count: number;
  start: number;
  width: number;
  /** Mean requests per bucket. */
  rate?: number;
  /** Median latency of the fast path, ms. */
  median?: number;
  incidents?: readonly Incident[];
  /** The slow population: its share of requests, how many times slower its median is, and its
   * spread. A large share and factor make two bands (cache hits and misses). */
  tail?: { share: number; factor: number; spread?: number };
  scale?: LatencyScale;
}): SpectrumBucket[] {
  const random = seeded(seed);
  const edges = Array.from({ length: scale.bins + 1 }, (_, i) => latencyAt(i / scale.bins, scale));
  const buckets: SpectrumBucket[] = [];
  for (let i = 0; i < count; i++) {
    let slow = 1,
      failing = 0;
    for (const incident of incidents) {
      const t = (i - incident.at) / Math.max(incident.duration, 1);
      if (t >= 0 && t <= 1) {
        const shape = Math.sin(Math.PI * t) ** 2;
        slow = Math.max(slow, 1 + (incident.slowdown - 1) * shape);
        failing = Math.max(failing, incident.errorRate * shape);
      }
    }
    const wave = 1 + 0.22 * Math.sin((i / count) * Math.PI * 2.4 + 0.6);
    const requests = Math.max(0, Math.round(rate * wave * (0.85 + 0.3 * random())));
    const fastMedian = median * slow * (0.92 + 0.16 * random());
    const tailShare = Math.min(0.9, tail.share * (0.8 + 0.4 * random()) + 0.12 * (slow - 1));
    const histogram = new Array(scale.bins).fill(0);
    for (let bin = 0; bin < scale.bins; bin++) {
      const share = (lo: number, hi: number, m: number, s: number) =>
        lognormalCdf(hi, m, s) - lognormalCdf(lo, m, s);
      const p =
        (1 - tailShare) * share(edges[bin], edges[bin + 1], fastMedian, 0.42) +
        tailShare *
          share(edges[bin], edges[bin + 1], fastMedian * tail.factor * slow, tail.spread ?? 0.7);
      histogram[bin] = Math.round(requests * p * (0.9 + 0.2 * random()));
    }
    const nonEmpty = histogram.flatMap((n, bin) => (n > 0 ? [bin] : []));
    buckets.push({
      start: start + i * width,
      count: histogram.reduce((sum, n) => sum + n, 0),
      errors: Math.round(requests * (0.0015 + failing) * (0.6 + 0.8 * random())),
      histogram,
      p50: histogramQuantile(histogram, 0.5, scale),
      p95: histogramQuantile(histogram, 0.95, scale),
      p99: histogramQuantile(histogram, 0.99, scale),
      min: nonEmpty.length ? edges[nonEmpty[0]] : 0,
      max: nonEmpty.length ? edges[nonEmpty[nonEmpty.length - 1] + 1] : 0,
    });
  }
  return buckets;
}
