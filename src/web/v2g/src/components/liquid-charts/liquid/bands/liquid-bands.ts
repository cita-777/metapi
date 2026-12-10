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
"use client";

import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import { chartPresence, frameDelta, sizeCanvas, substeps } from "@/components/liquid-charts/liquid/core/presence";
import { FIELD_LENGTH, LiquidField, NX, NZ } from "@/components/liquid-charts/liquid/glass/liquid-field";
import { focusPresses, trackPointer } from "@/components/liquid-charts/liquid/core/liquid-pointer";
import { liquidFeel } from "@/components/liquid-charts/liquid/core/liquid-feel";
import type { Rgb, Theme } from "@/components/liquid-charts/liquid/core/colour";
import { useEffect, useRef, useState } from "react";

/**
 * Liquid bands: the area chart's liquid (a lit surface, a body that deepens below it, fine hatching,
 * a soft bloom above) poured into any number of bands, each a run of liquid between a top and a
 * bottom edge over [x0, x1]. A flat band with `radius` is a pool: a treemap compartment or a strata
 * layer. A band whose ends sit at different heights follows a sankey link's curve (a cubic with its
 * control points at the middle x), so flows are the same material as areas.
 *
 * Bands draw in order, later ones on top. Every chart on a page shares one WebGL2 context for them
 * and copies its frame to its own 2D canvas.
 */

export type LiquidBand = {
  key: string;
  /** Optional consumer revision echoed by onPaint; omitted revisions are 0. No visual effect. */
  revision?: number;
  x0: number;
  x1: number;
  /** The surface's y at x0 and x1, and the floor's; equal pairs make a flat pool. */
  top: readonly [number, number];
  bottom: readonly [number, number];
  colour: Rgb;
  /** 1 lit in its colour, 0 graphite (out of focus). */
  lit?: number;
  /** 0–1: the surface flares and the body brightens a little. */
  focus?: number;
  /** Corner radius: set it for pools (walled, rounded); leave 0 for flows, which are open-ended. */
  radius?: number;
  /** Etched: another state of the same amount (projected, estimated), as frosted lanes. */
  etched?: boolean;
  /** How the entrance pours: `rise` fills from the floor (pools), `along` runs along x (flows). */
  pour?: "rise" | "along";
  /** Seconds after the entrance starts that this band begins to pour. */
  delay?: number;
  /** Bloom above the surface on dark cards, 0–1 (default 1 for flows, 0.4 for pools). */
  bloom?: number;
  /** The body's opacity at the floor, 0–1 (default 0.3), so a band's whole area still reads. */
  floor?: number;
  /** Where a band new to the canvas starts before it springs to its place (a drill zooming a
   * compartment out of its parent). Without it a new band appears in place and pours. */
  from?: Partial<Pick<LiquidBand, "x0" | "x1" | "top" | "bottom">>;
};
/** A band as drawn this frame: sprung geometry, eased tone and focus, entrance fill, and its
 * liquid's simulated surface (`LiquidField.rows`: across a pool, or across a flow's front). */
export type LiquidBandFrame = LiquidBand & {
  lit: number;
  focus: number;
  fill: number;
  field?: Float32Array;
};

/** A submitted canvas revision, not a layout/onFrame or capability notification.
 * `host` revokes a prior receipt or identifies a band that could not be submitted. */
export type LiquidBandPaintOutcome = {
  key: string;
  revision: number;
  status: "native" | "host";
  reason?: string;
};
export type LiquidBandOnPaint = (outcomes: readonly LiquidBandPaintOutcome[]) => void;
type BandScene = {
  theme: Theme;
  bands: readonly LiquidBandFrame[];
  /** Bound to this submitted scene, including redraws after resize/context restoration. */
  onPaint?: LiquidBandOnPaint;
};

/** The edge's height share at x share `u` along a flow: the sankey link cubic, inverted for x. */
export function bandCurve(u: number) {
  let t = Math.max(0, Math.min(1, u));
  const target = t;
  for (let i = 0; i < 5; i++) {
    const x = 1.5 * t * (1 - t) + t * t * t;
    const dx = 1.5 - 3 * t + 3 * t * t;
    t = Math.max(0, Math.min(1, t - (x - target) / Math.max(dx, 1e-3)));
  }
  return t * t * (3 - 2 * t);
}

/** A band's top or bottom y at x. */
export function bandEdge(
  band: Pick<LiquidBand, "x0" | "x1">,
  edge: readonly [number, number],
  x: number,
) {
  const span = Math.max(band.x1 - band.x0, 1e-3);
  return edge[0] + (edge[1] - edge[0]) * bandCurve((x - band.x0) / span);
}

/** The band's outline as an SVG path (hit areas, focus rings, the flat fallback). Flows use the
 * same cubic the shader does; pools are rounded rects. */
export function bandPath(band: LiquidBand) {
  const { x0, x1, top, bottom } = band;
  const r = Math.min(band.radius ?? 0, (x1 - x0) / 2, (bottom[0] - top[0]) / 2);
  if (r > 0 && top[0] === top[1] && bottom[0] === bottom[1]) {
    const y0 = top[0],
      y1 = bottom[0];
    return `M${x0 + r} ${y0}H${x1 - r}A${r} ${r} 0 0 1 ${x1} ${y0 + r}V${y1 - r}A${r} ${r} 0 0 1 ${x1 - r} ${y1}H${x0 + r}A${r} ${r} 0 0 1 ${x0} ${y1 - r}V${y0 + r}A${r} ${r} 0 0 1 ${x0 + r} ${y0}Z`;
  }
  const m = (x0 + x1) / 2;
  return `M${x0} ${top[0]}C${m} ${top[0]} ${m} ${top[1]} ${x1} ${top[1]}L${x1} ${bottom[1]}C${m} ${bottom[1]} ${m} ${bottom[0]} ${x0} ${bottom[0]}Z`;
}

const vertexSource = `#version 300 es
in vec2 position;
void main() { gl_Position = vec4(position, 0., 1.); }`;

const fragmentSource = `#version 300 es
precision highp float;
precision highp sampler2D;
uniform vec2 uSize;
uniform float uRatio;
uniform int uCount;
uniform sampler2D uBands;
uniform float uTheme;
out vec4 outputColour;
// How much of this device pixel lies on the inside of an edge d px away (positive inside): a box
// one device px wide, so an outline is as fine as a vector path's at any pixel ratio.
float cover(float d) { return clamp(.5 + d * uRatio, 0., 1.); }

// The sankey link cubic (control points at the middle x), solved for t at x share u.
float curve(float u) {
  u = clamp(u, 0., 1.);
  float t = u;
  for (int i = 0; i < 5; i++) {
    float x = 1.5 * t * (1. - t) + t * t * t;
    float dx = 1.5 - 3. * t + 3. * t * t;
    t = clamp(t - (x - u) / max(dx, 1e-3), 0., 1.);
  }
  return t * t * (3. - 2. * t);
}

const int NX = ${NX};
float cellAt(int i, int x, int row) {
  int c = clamp(x, 0, NX - 1), base = 4 + row * (NX / 4);
  return texelFetch(uBands, ivec2(base + c / 4, i), 0)[c % 4];
}
// Band i's simulated surface at s (-1 to 1 across it), px; row 0 is the surface, row 1 the coat. A
// Catmull-Rom curve through its cells: a wide pool has wide cells, and straight segments between
// them would show as facets.
float fieldAt(int i, float s, int row) {
  float fx = clamp((s + 1.) * .5 * float(NX - 1), 0., float(NX - 1));
  int x1 = int(floor(fx));
  float t = fx - float(x1);
  float p0 = cellAt(i, x1 - 1, row), p1 = cellAt(i, x1, row), p2 = cellAt(i, x1 + 1, row),
        p3 = cellAt(i, x1 + 2, row);
  return p1 + .5 * t * (p2 - p0 + t * (2. * p0 - 5. * p1 + 4. * p2 - p3 + t * (3. * (p1 - p2) + p3 - p0)));
}

void main() {
  vec2 p = vec2(gl_FragCoord.x / uRatio, uSize.y - gl_FragCoord.y / uRatio);
  bool light = uTheme > .5;
  vec3 premultiplied = vec3(0.);
  float alpha = 0.;
  for (int i = 0; i < 512; i++) {
    if (i >= uCount) break;
    vec4 A = texelFetch(uBands, ivec2(0, i), 0); // x0, x1, top0, top1
    vec4 B = texelFetch(uBands, ivec2(1, i), 0); // bottom0, bottom1, radius, flags
    vec4 C = texelFetch(uBands, ivec2(2, i), 0); // colour, lit
    vec4 D = texelFetch(uBands, ivec2(3, i), 0); // focus, fill, bloom, floor
    float reach = D.z > 0. ? 20. : 1.;
    if (p.x < A.x - 1. || p.x > A.y + 1.) continue;
    if (p.y < min(A.z, A.w) - reach || p.y > max(B.x, B.y) + 1.) continue;
    float flags = B.w;
    bool walls = B.z > 0.;
    bool etched = mod(flags, 2.) > .5;
    bool along = mod(floor(flags / 2.), 2.) > .5;
    float span = max(A.y - A.x, 1e-3);
    float u = (p.x - A.x) / span;
    float e = curve(u);
    float top = mix(A.z, A.w, e), bottom = mix(B.x, B.y, e);
    float slope = mix(A.z, A.w, curve(u + 1. / span)) - top;
    float fill = D.y;
    float xMask = cover(p.x - A.x) * cover(A.y - p.x);
    // The liquid's simulated surface: a flow's front bends across its thickness; a pool's top
    // bends across its width, and the coat it left on the walls shows above it.
    float film = 0.;
    if (along) {
      float across = clamp((p.y - top) / max(bottom - top, 1.) * 2. - 1., -1., 1.);
      float front = span * fill;
      xMask *= cover(-(p.x - (A.x + front + fieldAt(i, across, 0) * clamp(front / 6., 0., 1.))));
    } else {
      float level = mix(bottom, top, min(fill, 1.));
      float fade = clamp((bottom - level) / 6., 0., 1.), across = u * 2. - 1.;
      top = level - fieldAt(i, across, 0) * fade;
      float coat = fieldAt(i, across, 1) * fade;
      if (coat > .3) film = cover(p.y - (level - coat)) * cover(-(p.y - top));
    }
    float thickness = max(bottom - top, .5);
    float raw = p.y - top;
    float dist = raw / sqrt(1. + slope * slope);
    float under = max(dist, 0.);
    float depth = clamp(raw / thickness, 0., 1.);
    float mask;
    float rim = 1., wallShade = 1.;
    if (walls) {
      vec2 c = vec2((A.x + A.y) * .5, (top + bottom) * .5);
      vec2 h = vec2(span * .5, thickness * .5);
      float r = min(B.z, min(h.x, h.y));
      vec2 q = abs(p - c) - h + r;
      float sd = length(max(q, 0.)) + min(max(q.x, q.y), 0.) - r;
      mask = cover(-(sd));
      float wall = min(p.x - A.x, A.y - p.x);
      wallShade = mix(.6, 1., smoothstep(0., 14., wall));
      rim = mix(.7, 1., smoothstep(0., 10., wall));
    } else {
      mask = cover(dist) * cover(bottom - p.y) * xMask;
    }
    vec3 colour = C.rgb;
    float lit = C.a;
    float luma = dot(colour, vec3(.299, .587, .114));
    colour = mix(vec3(mix(luma, light ? .62 : .42, .5)), colour, lit);
    float focus = D.x;
    float floorAlpha = D.w;
    float meniscus = exp(-under / 5.);
    float burn = focus * exp(-under / 6.);
    float a;
    vec3 shade;
    if (light) {
      float wash = mix(floorAlpha * .55, .46, pow(1. - depth, 1.65)) * (etched ? .8 : 1.);
      a = max(wash * wallShade, max(meniscus * .56 * rim, burn * .9));
      shade = mix(colour, vec3(.96), meniscus * .16);
      shade = mix(shade, mix(colour, vec3(.08), .38), burn);
    } else {
      float body = mix(floorAlpha, .85, pow(1. - depth, 1.6)) * (etched ? .8 : 1.);
      shade = mix(colour, mix(colour, vec3(1.), .38), meniscus * .65);
      shade = mix(shade, mix(colour, vec3(1.), .3), focus * .25);
      shade = mix(shade, mix(colour, vec3(1.), .88), burn);
      a = max(body * wallShade * (1. + .15 * focus), max(meniscus * .92 * rim, burn));
    }
    a = min(a, 1.) * mix(.55, 1., lit);
    // Fine diagonal hatching inside the material, as in the area; denser frosted lanes if etched.
    float lane = abs(fract((p.x + p.y) / 18.) - .5) * 18.;
    float hatch = (1. - smoothstep(.35, 1.3, lane)) * smoothstep(4., 36., under) * pow(1. - depth, .7)
                * (.07 + .05 * focus);
    if (etched) {
      float et = abs(fract((p.x + p.y) / 7.) - .5) * 7.;
      float frost = (1. - smoothstep(.5, 1.5, et)) * smoothstep(1., 10., under) * mix(.3, .14, depth);
      hatch = max(hatch, frost * (light ? .9 : 1.));
    }
    vec3 lanes = mix(colour, vec3(1.), light ? .6 : .55);
    vec3 col = lanes * hatch + shade * a * (1. - hatch);
    a = hatch + a * (1. - hatch);
    col *= mask;
    a *= mask;
    // The coat: a thin translucent film of the liquid on the glass above a pool's surface.
    if (film > 0.) {
      float fa = film * (light ? .16 : .22) * mix(.55, 1., lit) * xMask;
      col += mix(colour, vec3(1.), light ? .35 : .2) * fa * (1. - a);
      a += fa * (1. - a);
    }
    // A soft bloom above the surface on dark cards, in the band's own colour.
    if (!light && D.z > 0.) {
      float outside = 1. - cover(dist);
      float bloom = exp(-pow(max(-dist, 0.) / (6.5 + 4. * focus), 2.)) * outside
                  * (.26 + .7 * focus) * D.z * rim * xMask * mix(.4, 1., lit);
      col += colour * bloom * (1. - a);
      a += bloom * (1. - a);
    }
    premultiplied = col + premultiplied * (1. - a);
    alpha = a + alpha * (1. - a);
  }
  float noise = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))) - .5;
  outputColour = vec4(premultiplied + noise / 255. * alpha, alpha);
}
`;

const NAMES = ["uSize", "uRatio", "uCount", "uBands", "uTheme"];

type Painter = {
  gl: WebGL2RenderingContext;
  canvas: HTMLCanvasElement;
  program: WebGLProgram;
  location: Record<string, WebGLUniformLocation | null>;
  generation: number;
};

function build(gl: WebGL2RenderingContext) {
  const program = gl.createProgram();
  if (!program) return null;
  for (const [type, source] of [
    [gl.VERTEX_SHADER, vertexSource],
    [gl.FRAGMENT_SHADER, fragmentSource],
  ] as const) {
    const shader = gl.createShader(type);
    if (!shader) return null;
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      console.warn("Liquid bands shader:", gl.getShaderInfoLog(shader));
      return null;
    }
    gl.attachShader(program, shader);
    gl.deleteShader(shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;
  gl.useProgram(program);
  const buffer = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const position = gl.getAttribLocation(program, "position");
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  const location = Object.fromEntries(
    NAMES.map((name) => [name, gl.getUniformLocation(program, name)]),
  );
  return { program, location };
}

const painters = new WeakMap<Document, Painter | null>();
const clients = new Set<() => void>();

function sharedPainter(doc: Document): Painter | null {
  if (painters.has(doc)) return painters.get(doc) ?? null;
  const surface = doc.createElement("canvas");
  let gl: WebGL2RenderingContext | null = null;
  try {
    gl = surface.getContext("webgl2", {
      alpha: true,
      premultipliedAlpha: true,
      antialias: false,
      powerPreference: "low-power",
    });
  } catch {
    // A denied or lost graphics service must not stop the chart: it draws flat instead.
    gl = null;
  }
  const built = gl && build(gl);
  const painter = gl && built ? { gl, canvas: surface, ...built, generation: 0 } : null;
  if (painter) {
    surfacePainters.set(surface, painter);
    surface.addEventListener("webglcontextlost", onContextLost);
    surface.addEventListener("webglcontextrestored", onContextRestored);
  }
  painters.set(doc, painter);
  return painter;
}

/* The context handlers live at module level and find their painter through the event's surface.
 * A closure made inside `sharedPainter` shares the scope it is made in (after minification, the
 * first `createLiquidBands(canvas)` call), so the shared surface kept that chart's detached page
 * alive for the life of the document. */
const surfacePainters = new WeakMap<EventTarget, Painter>();
const paintLossListeners = new WeakMap<Painter, Set<() => void>>();
function onContextLost(event: Event) {
  event.preventDefault();
  const painter = event.currentTarget ? surfacePainters.get(event.currentTarget) : undefined;
  if (painter) paintLossListeners.get(painter)?.forEach((invalidate) => invalidate());
}
function onContextRestored(event: Event) {
  const painter = event.currentTarget ? surfacePainters.get(event.currentTarget) : undefined;
  const rebuilt = painter && build(painter.gl);
  if (!painter || !rebuilt) return;
  Object.assign(painter, rebuilt);
  painter.generation++;
  clients.forEach((redraw) => redraw());
}

/** Floats per band: four texels of shape and look, then the surface row and the coat row. */
const FLOATS = 16 + NX * 2;
const TEXELS = FLOATS / 4;

/** A liquid band renderer for `canvas` (a 2D canvas fed from the page's shared WebGL2 context).
 * Returns null without WebGL2; the chart then draws flat with `bandPath`. */
export function createLiquidBands(canvas: HTMLCanvasElement, onPaint?: LiquidBandOnPaint) {
  const painter = sharedPainter(canvas.ownerDocument);
  const output = painter ? canvas.getContext("2d") : null;
  if (!painter || !output) return null;
  const p = painter;
  const gl = p.gl;
  let texture: WebGLTexture | null = null,
    generation = -1,
    rows = 0,
    width = 1,
    height = 1,
    ratio = 1,
    packed = new Float32Array(0),
    last: BandScene | null = null,
    submitted: BandScene | null = null,
    destroyed = false;
  let emitted: { callback: LiquidBandOnPaint; outcomes: readonly LiquidBandPaintOutcome[] } | null =
    null;

  function emit(
    callback: LiquidBandOnPaint | undefined,
    outcomes: readonly LiquidBandPaintOutcome[],
  ) {
    if (!callback) return;
    if (
      emitted?.callback === callback &&
      emitted.outcomes.length === outcomes.length &&
      outcomes.every((outcome, index) => {
        const prior = emitted!.outcomes[index];
        return (
          prior.key === outcome.key &&
          prior.revision === outcome.revision &&
          prior.status === outcome.status &&
          prior.reason === outcome.reason
        );
      })
    )
      return;
    // Callback identity is part of the receipt: never dedupe across a new consumer/lease.
    emitted = { callback, outcomes: outcomes.map((outcome) => ({ ...outcome })) };
    callback(outcomes);
  }

  const receipt = (
    band: LiquidBandFrame,
    status: "native" | "host",
    reason?: string,
  ): LiquidBandPaintOutcome => ({
    key: band.key,
    revision: band.revision ?? 0,
    status,
    ...(reason ? { reason } : {}),
  });
  function invalidate(reason: string) {
    if (submitted)
      emit(
        submitted.onPaint ?? onPaint,
        submitted.bands.map((band) => receipt(band, "host", reason)),
      );
    submitted = null;
  }
  function report(scene: BandScene, count: number, reason?: string) {
    const callback = scene.onPaint ?? onPaint;
    // Revoke the previous owner's permission even when the replacement reuses its revisions.
    if (submitted) {
      const previousCallback = submitted.onPaint ?? onPaint;
      if (previousCallback !== callback) {
        emit(
          previousCallback,
          submitted.bands.map((band) => receipt(band, "host", "Native band paint owner replaced.")),
        );
      } else {
        const membership = new Map<string, Set<number>>();
        for (const band of scene.bands) {
          let revisions = membership.get(band.key);
          if (!revisions) membership.set(band.key, (revisions = new Set()));
          revisions.add(band.revision ?? 0);
        }
        const removed = submitted.bands.filter(
          (old) => !membership.get(old.key)?.has(old.revision ?? 0),
        );
        if (removed.length)
          emit(
            previousCallback,
            removed.map((band) => receipt(band, "host", "Band removed or replaced.")),
          );
      }
    }
    submitted = scene;
    emit(
      callback,
      scene.bands.map((band, index) =>
        receipt(
          band,
          index < count ? "native" : "host",
          index < count ? undefined : (reason ?? "Native band capacity is 512."),
        ),
      ),
    );
  }

  function resize(nextWidth: number, nextHeight: number) {
    const nextRatio = pixelRatio(2);
    if (nextWidth === width && nextHeight === height && nextRatio === ratio) return;
    width = nextWidth;
    height = nextHeight;
    ratio = nextRatio;
    // A lost context can't repaint until the restore: keep the picture through the resize.
    sizeCanvas(
      canvas,
      Math.max(1, Math.round(width * ratio)),
      Math.max(1, Math.round(height * ratio)),
      gl.isContextLost(),
    );
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
    if (last) draw(last);
  }

  function draw(scene: BandScene) {
    if (destroyed) return;
    last = scene;
    let count: number;
    try {
      count = submit(scene);
    } catch (error) {
      if (!(scene.onPaint ?? onPaint)) throw error;
      report(scene, 0, `Native band draw failed: ${String(error)}`);
      return;
    }
    if (scene.onPaint ?? onPaint)
      report(scene, Math.max(0, count), count < 0 ? "Native band context lost." : undefined);
    else if (submitted) invalidate("Native band paint observation ended.");
  }

  function submit(scene: BandScene): number {
    if (gl.isContextLost()) return -1;
    const backingWidth = canvas.width,
      backingHeight = canvas.height;
    output!.clearRect(0, 0, backingWidth, backingHeight);
    const count = Math.min(512, scene.bands.length);
    if (!count) return 0;
    if (generation !== p.generation || !texture) {
      texture = gl.createTexture();
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
      generation = p.generation;
      rows = 0;
    }
    if (packed.length !== count * FLOATS) packed = new Float32Array(count * FLOATS);
    for (let i = 0; i < count; i++) {
      const band = scene.bands[i];
      const pool = (band.radius ?? 0) > 0;
      packed.set(
        [
          band.x0,
          band.x1,
          band.top[0],
          band.top[1],
          band.bottom[0],
          band.bottom[1],
          band.radius ?? 0,
          (band.etched ? 1 : 0) + ((band.pour ?? (pool ? "rise" : "along")) === "along" ? 2 : 0),
          band.colour[0],
          band.colour[1],
          band.colour[2],
          band.lit,
          band.focus,
          band.fill,
          band.bloom ?? (pool ? 0.4 : 1),
          band.floor ?? 0.3,
        ],
        i * FLOATS,
      );
      if (band.field) {
        packed.set(band.field.subarray(0, NX), i * FLOATS + 16);
        packed.set(band.field.subarray(NX * NZ, NX * NZ + NX), i * FLOATS + 16 + NX);
      } else packed.fill(0, i * FLOATS + 16, (i + 1) * FLOATS);
    }
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 4);
    if (rows !== count) {
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA32F, TEXELS, count, 0, gl.RGBA, gl.FLOAT, packed);
      rows = count;
    } else gl.texSubImage2D(gl.TEXTURE_2D, 0, 0, 0, TEXELS, count, gl.RGBA, gl.FLOAT, packed);

    // The shared surface only grows; each client renders into its bottom-left corner.
    if (p.canvas.width < backingWidth) p.canvas.width = backingWidth;
    if (p.canvas.height < backingHeight) p.canvas.height = backingHeight;
    gl.viewport(0, 0, backingWidth, backingHeight);
    gl.useProgram(p.program);
    const { location } = p;
    gl.uniform2f(location.uSize, width, height);
    gl.uniform1f(location.uRatio, ratio);
    gl.uniform1i(location.uCount, count);
    gl.uniform1i(location.uBands, 0);
    gl.uniform1f(location.uTheme, scene.theme === "light" ? 1 : 0);
    gl.clearColor(0, 0, 0, 0);
    gl.clear(gl.COLOR_BUFFER_BIT);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    // Opt-in only. Probe once; never drain the shared error queue to manufacture success.
    // An error may belong to another client, so conservatively leave this submission unconfirmed.
    if ((scene.onPaint ?? onPaint) && (gl.isContextLost() || gl.getError() !== gl.NO_ERROR))
      throw new Error("Shared WebGL error or context loss; band submission is unconfirmed.");
    output!.drawImage(
      p.canvas,
      0,
      p.canvas.height - backingHeight,
      backingWidth,
      backingHeight,
      0,
      0,
      backingWidth,
      backingHeight,
    );
    if ((scene.onPaint ?? onPaint) && gl.isContextLost())
      throw new Error("WebGL context lost during canvas copy.");
    return count;
  }

  const redraw = () => {
    if (last) draw(last);
  };
  clients.add(redraw);
  const lost = () => invalidate("Native band context lost.");
  const lossListeners = paintLossListeners.get(p) ?? new Set<() => void>();
  paintLossListeners.set(p, lossListeners);
  lossListeners.add(lost);
  return {
    resize,
    draw,
    destroy() {
      if (destroyed) return;
      destroyed = true;
      clients.delete(redraw);
      lossListeners.delete(lost);
      invalidate("Native band renderer disposed.");
      emitted = null;
      last = null;
      if (texture && !gl.isContextLost()) gl.deleteTexture(texture);
      output!.clearRect(0, 0, canvas.width, canvas.height);
    },
  };
}

export type LiquidBandsRenderer = NonNullable<ReturnType<typeof createLiquidBands>>;

/**
 * One liquid canvas for bands: treemap compartments, strata layers, sankey flows. Bands spring to
 * new geometry, ease between lit and graphite and in and out of focus, and hold a simulated
 * liquid (`LiquidField`) that pours in on entrance (pools rise, flows run along x), lands against
 * the walls and settles; its surface moves point by point, ripples under a sweeping pointer, and
 * sags and coats a pool's walls when the band comes into focus. `onFrame` receives every band as
 * drawn so labels can follow.
 * It draws only while something moves. Layouts are in plot px; the canvas reaches `bleed` px past
 * the plot so blooms fade out. `available` is false without WebGL2: draw `bandPath` flat instead.
 */
export function useLiquidBands({
  theme,
  layout,
  onFrame,
  onPaint,
  replay = 0,
  bleed = 20,
}: {
  theme: Theme;
  layout: (width: number, height: number) => LiquidBand[];
  onFrame?: (bands: LiquidBandFrame[], width: number, height: number) => void;
  /** Reports only after the WebGL draw and visible canvas copy, or revokes on failure/removal.
   * Keep callbacks bound to the same revisions/consumer lifetime as layout. */
  onPaint?: LiquidBandOnPaint;
  /** Change to replay the entrance. */
  replay?: number;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [available, setAvailable] = useState(true);
  const live = useRef({ theme, replay, layout, onFrame, onPaint, wake: () => {} });

  useEffect(() => {
    Object.assign(live.current, { theme, replay, layout, onFrame, onPaint });
    live.current.wake();
  });

  useEffect(() => {
    const surface = canvas.current,
      root = box.current;
    if (!surface || !root) return;
    const renderer = createLiquidBands(surface);
    if (!renderer) {
      setAvailable(false);
      live.current.onPaint?.(
        live.current.layout(root.clientWidth, root.clientHeight).map((band) => ({
          key: band.key,
          revision: band.revision ?? 0,
          status: "host",
          reason: "Native band canvas unavailable.",
        })),
      );
      return;
    }
    const shared = live.current;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0,
      height = 0;
    // A whole number of CSS px on a whole device pixel, or the browser resamples the canvas.
    const offset = { x: bleed, y: bleed };
    const observer = new ResizeObserver(() => {
      const r = root.getBoundingClientRect();
      const ratio = pixelRatio();
      const fraction = (value: number) => ((((value * ratio) % 1) + 1) % 1) / ratio;
      width = r.width;
      height = r.height;
      offset.x = bleed + fraction(r.left);
      offset.y = bleed + fraction(r.top);
      Object.assign(surface.style, {
        position: "absolute",
        left: `${-offset.x}px`,
        top: `${-offset.y}px`,
      });
      renderer.resize(Math.ceil(width + offset.x + bleed), Math.ceil(height + offset.y + bleed));
      wake();
    });
    observer.observe(root);
    const pointer = trackPointer(root, () => wake());
    const presence = chartPresence(root, () => wake(), { redraw });
    const presses = focusPresses();
    const feel = liquidFeel(root);
    let seeds = 0;
    type Spring = { value: number; velocity: number };
    const state = new Map<
      string,
      { geometry: Spring[]; lit: number; focus: number; liquid: LiquidField; field: Float32Array }
    >();
    const step = (s: Spring, target: number, dt: number) => {
      for (let k = 0, n = substeps(dt); k < n; k++) {
        s.velocity += (110 * (target - s.value) - 21 * s.velocity) * (dt / n);
        s.value += s.velocity * (dt / n);
      }
      if (Math.abs(target - s.value) < 0.2 && Math.abs(s.velocity) < 1) {
        s.value = target;
        s.velocity = 0;
        return false;
      }
      return true;
    };
    let replayed = shared.replay,
      start = presence.clock(performance.now()),
      raf = 0,
      last = 0;

    function frame(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
      // Offscreen or in a hidden tab: keep every band as it is and draw nothing until it is back.
      // Time runs on the presence clock, held meanwhile.
      if (!presence.active) {
        last = 0;
        return;
      }
      const now = presence.clock(frameTime);
      // The real time since the last frame. Past a quarter second the motion lands at its end (a
      // pour once it has started), and a settled frame (print, export) lands all of it.
      const { dt, snap } = frameDelta(now, last);
      const jump = snap || presence.settling;
      last = now;
      if (shared.replay !== replayed) {
        replayed = shared.replay;
        start = now;
        for (const s of state.values()) s.liquid.reset();
      }
      const elapsed = (now - start) / 1000;
      let moving = false;
      const seen = new Set<string>();
      const bands = shared.layout(width, height);
      // Bands that just came into focus (hover or keyboard) are pressed.
      const joined = reduced
        ? []
        : presses(bands.map((band) => ({ key: band.key, lit: band.lit ?? 1 })));
      const frames: LiquidBandFrame[] = bands.map((band) => {
        seen.add(band.key);
        const target = [band.x0, band.x1, band.top[0], band.top[1], band.bottom[0], band.bottom[1]];
        const lit = band.lit ?? 1,
          focus = band.focus ?? 0;
        let s = state.get(band.key);
        if (!s) {
          const f = band.from;
          const start = f
            ? [
                f.x0 ?? band.x0,
                f.x1 ?? band.x1,
                f.top?.[0] ?? band.top[0],
                f.top?.[1] ?? band.top[1],
                f.bottom?.[0] ?? band.bottom[0],
                f.bottom?.[1] ?? band.bottom[1],
              ]
            : target;
          s = {
            geometry: start.map((value) => ({ value, velocity: 0 })),
            lit,
            focus,
            liquid: new LiquidField(++seeds),
            field: new Float32Array(FIELD_LENGTH),
          };
          state.set(band.key, s);
          if (f) moving = true;
        }
        if (reduced || jump) {
          s.geometry.forEach((g, i) => {
            g.value = target[i];
            g.velocity = 0;
          });
          s.lit = lit;
          s.focus = focus;
        } else {
          s.geometry.forEach((g, i) => {
            if (step(g, target[i], dt)) moving = true;
          });
          s.lit += (lit - s.lit) * (1 - Math.exp(-11 * dt));
          s.focus += (focus - s.focus) * (1 - Math.exp(-11 * dt));
          if (Math.abs(lit - s.lit) > 0.004 || Math.abs(focus - s.focus) > 0.004) moving = true;
          else {
            s.lit = lit;
            s.focus = focus;
          }
        }
        const g = s.geometry.map((v) => v.value);
        // The liquid pours in once the band's delay passes: a pool rises to its top, a flow runs
        // to its end; either lands against the glass and settles.
        const along = (band.pour ?? ((band.radius ?? 0) > 0 ? "rise" : "along")) === "along";
        const run = Math.max(1, g[1] - g[0]),
          thick = Math.max(1, (g[4] - g[2] + g[5] - g[3]) / 2);
        const length = along ? run : thick,
          across = along ? thick : run;
        const launched = elapsed >= 0.2 + (band.delay ?? 0);
        if (reduced || (jump && launched)) s.liquid.settle(length);
        else {
          if (!launched) moving = true;
          let near: { s: number; push: number } | null = null;
          const ptr = pointer.current;
          if (ptr) {
            if (along) {
              const front = g[0] + s.liquid.front;
              const t0 = bandEdge({ x0: g[0], x1: g[1] }, [g[2], g[3]], front),
                t1 = bandEdge({ x0: g[0], x1: g[1] }, [g[4], g[5]], front);
              const proximity =
                Math.exp(-(((ptr.x - front) / 60) ** 2)) *
                Math.exp(-(((ptr.y - (t0 + t1) / 2) / Math.max(t1 - t0, 8)) ** 2));
              const push = ptr.vy * proximity;
              near = {
                s: Math.max(-1, Math.min(1, ((ptr.y - t0) / Math.max(t1 - t0, 1)) * 2 - 1)),
                push: Math.abs(push) < 2 ? 0 : push,
              };
            } else {
              const surfaceY = g[4] - s.liquid.front;
              const proximity =
                Math.exp(-(((ptr.x - (g[0] + g[1]) / 2) / (run * 0.7)) ** 2)) *
                Math.exp(-(((ptr.y - surfaceY) / 80) ** 2));
              const push = ptr.vx * proximity;
              near = {
                s: Math.max(-1, Math.min(1, ((ptr.x - g[0]) / run) * 2 - 1)),
                push: Math.abs(push) < 2 ? 0 : push,
              };
            }
          }
          if (joined.includes(band.key)) {
            s.liquid.press(near?.s ?? 0, across);
            feel.press(band.key, near !== null);
          }
          const liquidMoving = s.liquid.step(dt, {
            target: launched ? length : 0,
            thickness: across,
            depth: 20,
            ceiling: length + 1,
            pointer: near,
          });
          feel.after(band.key, s.liquid);
          if (liquidMoving) moving = true;
        }
        s.liquid.rows(s.field, 0, length);
        const fill = Math.max(0, s.liquid.front / length);
        return {
          ...band,
          x0: g[0],
          x1: g[1],
          top: [g[2], g[3]] as const,
          bottom: [g[4], g[5]] as const,
          lit: s.lit,
          focus: s.focus,
          fill,
          field: s.field,
        };
      });
      for (const key of state.keys()) if (!seen.has(key)) state.delete(key);
      if (pointer.settle(dt)) moving = true;
      renderer!.draw({
        theme: shared.theme,
        onPaint: shared.onPaint,
        bands: frames.map((band) => ({
          ...band,
          x0: band.x0 + offset.x,
          x1: band.x1 + offset.x,
          top: [band.top[0] + offset.y, band.top[1] + offset.y] as const,
          bottom: [band.bottom[0] + offset.y, band.bottom[1] + offset.y] as const,
        })),
      });
      shared.onFrame?.(frames, width, height);
      // It loops only on screen once entered (about a third visible); else it holds this frame.
      if (moving && presence.running) raf = requestAnimationFrame(frame);
      else last = 0;
    }
    function wake() {
      if (!raf) raf = requestAnimationFrame(frame);
    }
    /** Draws a frame now (print, export). */
    function redraw() {
      cancelAnimationFrame(raf);
      raf = 0;
      frame(performance.now());
    }
    shared.wake = wake;
    wake();
    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      pointer.stop();
      presence.stop();
      renderer.destroy();
      shared.wake = () => {};
    };
    // The bleed is fixed for the canvas's life.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { box, canvas, available };
}
