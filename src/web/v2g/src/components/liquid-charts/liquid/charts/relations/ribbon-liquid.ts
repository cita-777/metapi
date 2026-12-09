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

/**
 * Core request: liquid ribbons.
 *
 * The core's liquid bands (`useLiquidBands`) run along x, so a sankey's flows pour through them but
 * a chord's ribbons, which curve through a circle, cannot. This is the same liquid (a lit surface,
 * a body that thins away from it, fine diagonal hatching, a soft bloom on dark cards, graphite out
 * of focus, a flare in focus) poured into any ribbon from `ribbonPoint`: both edges are surfaces,
 * since a ribbon in a circle has no up. The mesh only covers the ribbon (and a margin for the
 * bloom); every pixel shades from its exact distance to the two edge curves, so tight U-turns stay
 * smooth. Ribbons spring to new ends, pour in from their source on entrance (and when they first
 * appear), and ease between lit and graphite. Every chart on a page shares one WebGL2 context for
 * them and copies its frame to its own 2D canvas. Kept here until the core carries it;
 * `useLiquidBands` could take a ribbon kind.
 */

import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import { chartPresence, frameDelta, sizeCanvas, substeps } from "@/components/liquid-charts/liquid/core/presence";
import { curveControl, ribbonPoint, type RibbonGeometry } from "./chord-layout";
import type { Rgb, Theme } from "@/components/liquid-charts/liquid/core/colour";
import { easeOut } from "@/components/liquid-charts/liquid/core/geometry";
import { ENTER } from "@/components/liquid-charts/liquid/core/format";
import { useEffect, useRef, useState } from "react";
import { polar } from "@/components/liquid-charts/liquid/core/arc";

export type LiquidRibbon = RibbonGeometry & {
  key: string;
  colour: Rgb;
  /** 1 lit in its colour, 0 graphite (out of focus). */
  lit?: number;
  /** 0–1: the surfaces flare and the body brightens a little. */
  focus?: number;
  /** Seconds after the entrance starts that this ribbon begins to pour. */
  delay?: number;
  /** Bloom past the edges on dark cards, 0–1 (default 1). */
  bloom?: number;
};
export type LiquidRibbonFrame = LiquidRibbon & { lit: number; focus: number; fill: number };

const vertexSource = `#version 300 es
in vec2 aPosition;
in vec3 aShape; // inside (1 body, 0 bloom margin), along, ribbon index
uniform vec2 uSize;
out vec2 vPos;
out float vInside;
out float vAlong;
flat out int vIndex;
void main() {
  vPos = aPosition;
  vInside = aShape.x;
  vAlong = aShape.y;
  vIndex = int(aShape.z + .5);
  gl_Position = vec4(aPosition.x / uSize.x * 2. - 1., 1. - aPosition.y / uSize.y * 2., 0., 1.);
}`;

const fragmentSource = `#version 300 es
precision highp float;
precision highp sampler2D;
in vec2 vPos;
in float vInside;
in float vAlong;
flat in int vIndex;
uniform sampler2D uRibbons;
uniform float uTheme;
uniform float uRatio;
out vec4 outputColour;

// Coverage of an outline at signed distance d (CSS px, positive inside): a box one device px wide,
// so the cut is as crisp as a vector edge at any pixel ratio.
float cover(float d) { return clamp(.5 + d * uRatio, 0., 1.); }
float dot2(vec2 v) { return dot(v, v); }
// Exact distance to the quadratic curve A, B, C (Inigo Quilez), or to the chord AC when straight.
float bezier(vec2 pos, vec2 A, vec2 B, vec2 C) {
  vec2 a = B - A;
  vec2 b = A - 2. * B + C;
  vec2 c = a * 2.;
  vec2 d = A - pos;
  if (dot(b, b) < .05) {
    vec2 ac = C - A;
    float t = clamp(dot(pos - A, ac) / max(dot(ac, ac), 1e-6), 0., 1.);
    return length(pos - A - ac * t);
  }
  float kk = 1. / dot(b, b);
  float kx = kk * dot(a, b);
  float ky = kk * (2. * dot(a, a) + dot(d, b)) / 3.;
  float kz = kk * dot(d, a);
  float res;
  float p = ky - kx * kx;
  float p3 = p * p * p;
  float q = kx * (2. * kx * kx - 3. * ky) + kz;
  float h = q * q + 4. * p3;
  if (h >= 0.) {
    h = sqrt(h);
    vec2 x = (vec2(h, -h) - q) / 2.;
    vec2 uv = sign(x) * pow(abs(x), vec2(1. / 3.));
    float t = clamp(uv.x + uv.y - kx, 0., 1.);
    res = dot2(d + (c + b * t) * t);
  } else {
    float z = sqrt(-p);
    float v = acos(clamp(q / (p * z * 2.), -1., 1.)) / 3.;
    float m = cos(v);
    float n = sin(v) * 1.732050808;
    vec3 t = clamp(vec3(m + m, -n - m, n - m) * z - kx, 0., 1.);
    res = min(dot2(d + (c + b * t.x) * t.x), dot2(d + (c + b * t.y) * t.y));
  }
  return sqrt(res);
}

void main() {
  vec4 E0 = texelFetch(uRibbons, ivec2(0, vIndex), 0); // edge 0: start, end
  vec4 E1 = texelFetch(uRibbons, ivec2(1, vIndex), 0); // edge 1: start, end
  vec4 C = texelFetch(uRibbons, ivec2(2, vIndex), 0);  // the edges' control points
  vec4 S = texelFetch(uRibbons, ivec2(3, vIndex), 0);  // fill length, bloom, focus, length
  vec4 K = texelFetch(uRibbons, ivec2(4, vIndex), 0);  // colour, lit
  bool light = uTheme > .5;
  float d0 = bezier(vPos, E0.xy, C.xy, E0.zw);
  float d1 = bezier(vPos, E1.xy, C.zw, E1.zw);
  float inside = vInside > .999 ? 1. : -1.;
  float e = inside * min(d0, d1);
  float half_ = max((d0 + d1) * .5, .5);
  float under = max(e, 0.);
  float depth = clamp(e / half_, 0., 1.);
  float xMask = cover(S.x - vAlong);
  float mask = cover(e) * xMask;
  vec3 colour = K.rgb;
  float lit = K.a;
  float luma = dot(colour, vec3(.299, .587, .114));
  colour = mix(vec3(mix(luma, light ? .62 : .42, .5)), colour, lit);
  float focus = S.z;
  float meniscus = exp(-under / 4.5);
  float burn = focus * exp(-under / 5.5);
  float floorAlpha = .22;
  float a;
  vec3 shade;
  if (light) {
    float wash = mix(floorAlpha * .55, .44, pow(1. - depth, 1.65));
    a = max(wash, max(meniscus * .56, burn * .9));
    shade = mix(colour, vec3(.97), meniscus * .16);
    shade = mix(shade, mix(colour, vec3(.09), .38), burn);
  } else {
    float body = mix(floorAlpha, .8, pow(1. - depth, 1.6));
    shade = mix(colour, mix(colour, vec3(1.), .38), meniscus * .65);
    shade = mix(shade, mix(colour, vec3(1.), .3), focus * .25);
    shade = mix(shade, mix(colour, vec3(1.), .88), burn);
    a = max(body * (1. + .15 * focus), max(meniscus * .9, burn));
  }
  a = min(a, 1.) * mix(.38, 1., lit);
  float lane = abs(fract((vPos.x + vPos.y) / 18.) - .5) * 18.;
  float hatch = (1. - smoothstep(.35, 1.3, lane)) * smoothstep(3., 22., under) * pow(1. - depth, .4)
              * (.07 + .05 * focus) * step(6., half_);
  vec3 lanes = mix(colour, vec3(1.), light ? .6 : .55);
  vec3 col = lanes * hatch + shade * a * (1. - hatch);
  a = hatch + a * (1. - hatch);
  col *= mask;
  a *= mask;
  if (!light && S.y > 0.) {
    float outside = 1. - cover(e);
    float bloom = exp(-pow(max(-e, 0.) / (6. + 4. * focus), 2.)) * outside
                * (.22 + .7 * focus) * S.y * xMask * mix(.35, 1., lit)
                // Gone by the margin's outer edge and at the ends, so no margin shows its shape.
                * smoothstep(0., .6, vInside) * smoothstep(0., 10., vAlong)
                * smoothstep(0., 10., S.w - vAlong);
    col += colour * bloom * (1. - a);
    a += bloom * (1. - a);
  }
  float noise = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))) - .5;
  outputColour = vec4(col + noise / 255. * a, a);
}`;

type Painter = {
  gl: WebGL2RenderingContext;
  canvas: HTMLCanvasElement;
  program: WebGLProgram;
  vao: WebGLVertexArrayObject;
  vertices: WebGLBuffer;
  indices: WebGLBuffer;
  texture: WebGLTexture;
  location: Record<string, WebGLUniformLocation | null>;
  generation: number;
};

/** Floats per vertex: x, y, inside, along, ribbon index. */
const FLOATS = 5;
/** Texels per ribbon in the data texture, and floats in each. */
const TEXELS = 5;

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
      console.warn("Liquid ribbons shader:", gl.getShaderInfoLog(shader));
      return null;
    }
    gl.attachShader(program, shader);
    gl.deleteShader(shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) return null;
  const vao = gl.createVertexArray();
  const vertices = gl.createBuffer();
  const indices = gl.createBuffer();
  const texture = gl.createTexture();
  if (!vao || !vertices || !indices || !texture) return null;
  gl.bindVertexArray(vao);
  gl.bindBuffer(gl.ARRAY_BUFFER, vertices);
  gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, indices);
  const stride = FLOATS * 4;
  const attribute = (name: string, size: number, offset: number) => {
    const at = gl.getAttribLocation(program, name);
    if (at < 0) return;
    gl.enableVertexAttribArray(at);
    gl.vertexAttribPointer(at, size, gl.FLOAT, false, stride, offset * 4);
  };
  attribute("aPosition", 2, 0);
  attribute("aShape", 3, 2);
  gl.bindVertexArray(null);
  gl.bindTexture(gl.TEXTURE_2D, texture);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.NEAREST);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
  const location = Object.fromEntries(
    ["uSize", "uTheme", "uRatio", "uRibbons"].map((name) => [
      name,
      gl.getUniformLocation(program, name),
    ]),
  );
  return { program, vao, vertices, indices, texture, location };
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
      antialias: true,
      stencil: true,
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
 * first renderer's `canvas` call), so the shared surface kept that chart's detached page alive for
 * the life of the document. */
const surfacePainters = new WeakMap<EventTarget, Painter>();
function onContextLost(event: Event) {
  event.preventDefault();
}
function onContextRestored(event: Event) {
  const painter = event.currentTarget ? surfacePainters.get(event.currentTarget) : undefined;
  const rebuilt = painter && build(painter.gl);
  if (!painter || !rebuilt) return;
  Object.assign(painter, rebuilt);
  painter.generation++;
  clients.forEach((redraw) => redraw());
}

/** Bloom reaches this far past each edge, px. */
const BLOOM = 18;

/**
 * The ribbon's coverage mesh, written into `vertices` and `indices`: rows along it, each row a
 * margin vertex past one edge, points across (enough that the ends follow their arcs), and a
 * margin vertex past the other edge. The shader works out the liquid from each pixel's distance to
 * the edges, so the mesh only has to cover the ribbon and its bloom.
 */
export function ribbonMesh(
  ribbon: LiquidRibbonFrame,
  index: number,
  vertices: number[],
  indices: number[],
  shift = { x: 0, y: 0 },
) {
  const first = vertices.length / FLOATS;
  const geometry: RibbonGeometry = {
    ...ribbon,
    cx: ribbon.cx + shift.x,
    cy: ribbon.cy + shift.y,
  };
  const outer = Math.max(
    Math.abs(ribbon.source[1] - ribbon.source[0]),
    Math.abs(ribbon.target[1] - ribbon.target[0]),
  );
  const across = Math.max(4, Math.min(28, Math.ceil((outer * ribbon.radius) / 5)));
  const edge0 = [0, 0.5, 1].map((u) => ribbonPoint(geometry, u, 0));
  const edge1 = [0, 0.5, 1].map((u) => ribbonPoint(geometry, u, 1));
  const length = (e: { x: number; y: number }[]) =>
    Math.hypot(e[1].x - e[0].x, e[1].y - e[0].y) + Math.hypot(e[2].x - e[1].x, e[2].y - e[1].y);
  const steps = Math.max(12, Math.min(72, Math.round(Math.max(length(edge0), length(edge1)) / 6)));
  const rows: { x: number; y: number }[][] = [];
  for (let i = 0; i <= steps; i++) {
    const u = i / steps;
    const row: { x: number; y: number }[] = [];
    for (let k = 0; k <= across; k++) row.push(ribbonPoint(geometry, u, k / across));
    rows.push(row);
  }
  const middle = Math.floor(across / 2);
  let along = 0;
  let side0 = 1,
    side1 = 1;
  const last = across;
  for (let i = 0; i <= steps; i++) {
    const row = rows[i];
    if (i > 0)
      along += Math.hypot(
        row[middle].x - rows[i - 1][middle].x,
        row[middle].y - rows[i - 1][middle].y,
      );
    const width = Math.hypot(row[last].x - row[0].x, row[last].y - row[0].y);
    // Edge normals, pointing away from the ribbon.
    const prev = rows[Math.max(0, i - 1)],
      next = rows[Math.min(steps, i + 1)];
    const normal = (k: number, away: { x: number; y: number }, sign: number) => {
      const tx = next[k].x - prev[k].x,
        ty = next[k].y - prev[k].y;
      const size = Math.hypot(tx, ty) || 1;
      let nx = -ty / size,
        ny = tx / size;
      let s = sign;
      if (width > 0.5) s = nx * (row[k].x - away.x) + ny * (row[k].y - away.y) >= 0 ? 1 : -1;
      nx *= s;
      ny *= s;
      return { nx, ny, s };
    };
    const n0 = normal(0, row[last], side0);
    const n1 = normal(last, row[0], side1);
    side0 = n0.s;
    side1 = n1.s;
    vertices.push(row[0].x + n0.nx * BLOOM, row[0].y + n0.ny * BLOOM, 0, along, index);
    for (const point of row) vertices.push(point.x, point.y, 1, along, index);
    vertices.push(row[last].x + n1.nx * BLOOM, row[last].y + n1.ny * BLOOM, 0, along, index);
  }
  // The body first, then the bloom margins, so the stencil keeps the body wherever a tight
  // curve folds a margin back over it.
  const columns = across + 3;
  const quad = (i: number, k: number) => {
    const a = first + i * columns + k,
      b = a + 1,
      c = a + columns,
      d = c + 1;
    indices.push(a, c, b, b, c, d);
  };
  for (let i = 0; i < steps; i++) for (let k = 1; k < columns - 2; k++) quad(i, k);
  for (let i = 0; i < steps; i++) {
    quad(i, 0);
    quad(i, columns - 2);
  }
  return along;
}

/** A liquid ribbon renderer for `canvas` (a 2D canvas fed from the page's shared WebGL2
 * context). Null without WebGL2; the chart then draws `ribbonPath` flat. */
export function createLiquidRibbons(canvas: HTMLCanvasElement) {
  const painter = sharedPainter(canvas.ownerDocument);
  const output = painter ? canvas.getContext("2d") : null;
  if (!painter || !output) return null;
  const p = painter;
  const gl = p.gl;
  let width = 1,
    height = 1,
    ratio = 1,
    last: {
      theme: Theme;
      ribbons: readonly LiquidRibbonFrame[];
      shift: { x: number; y: number };
    } | null = null;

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

  function draw(scene: {
    theme: Theme;
    ribbons: readonly LiquidRibbonFrame[];
    shift: { x: number; y: number };
  }) {
    last = scene;
    if (gl.isContextLost()) return;
    const backingWidth = canvas.width,
      backingHeight = canvas.height;
    output!.clearRect(0, 0, backingWidth, backingHeight);
    const shown = scene.ribbons.filter((ribbon) => ribbon.fill > 0);
    if (!shown.length) return;
    const vertices: number[] = [];
    const indices: number[] = [];
    const data = new Float32Array(shown.length * TEXELS * 4);
    const ranges: [number, number][] = [];
    shown.forEach((ribbon, i) => {
      const from = indices.length;
      const along = ribbonMesh(ribbon, i, vertices, indices, scene.shift);
      ranges.push([from, indices.length - from]);
      const cx = ribbon.cx + scene.shift.x,
        cy = ribbon.cy + scene.shift.y;
      const head = ribbon.head ?? 0;
      const [a0, a1] = ribbon.source,
        [b0, b1] = ribbon.target;
      const s0 = polar(cx, cy, ribbon.radius, a0),
        t0 = polar(cx, cy, ribbon.radius - head, b1),
        s1 = polar(cx, cy, ribbon.radius, a1),
        t1 = polar(cx, cy, ribbon.radius - head, b0),
        c0 = curveControl(cx, cy, ribbon.radius, a0, b1),
        c1 = curveControl(cx, cy, ribbon.radius, a1, b0);
      data.set(
        [
          s0.x,
          s0.y,
          t0.x,
          t0.y,
          s1.x,
          s1.y,
          t1.x,
          t1.y,
          c0.x,
          c0.y,
          c1.x,
          c1.y,
          ribbon.fill >= 1 ? along + 4 : ribbon.fill * along,
          ribbon.bloom ?? 1,
          ribbon.focus,
          along,
          ribbon.colour[0],
          ribbon.colour[1],
          ribbon.colour[2],
          ribbon.lit,
        ],
        i * TEXELS * 4,
      );
    });
    if (p.canvas.width < backingWidth) p.canvas.width = backingWidth;
    if (p.canvas.height < backingHeight) p.canvas.height = backingHeight;
    gl.viewport(0, p.canvas.height - backingHeight, backingWidth, backingHeight);
    gl.useProgram(p.program);
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, p.texture);
    gl.pixelStorei(gl.UNPACK_ALIGNMENT, 4);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA32F, TEXELS, shown.length, 0, gl.RGBA, gl.FLOAT, data);
    gl.bindVertexArray(p.vao);
    gl.bindBuffer(gl.ARRAY_BUFFER, p.vertices);
    gl.bufferData(gl.ARRAY_BUFFER, new Float32Array(vertices), gl.DYNAMIC_DRAW);
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, p.indices);
    gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, new Uint32Array(indices), gl.DYNAMIC_DRAW);
    const { location } = p;
    gl.uniform2f(location.uSize, width, height);
    gl.uniform1f(location.uTheme, scene.theme === "light" ? 1 : 0);
    gl.uniform1f(location.uRatio, ratio);
    gl.uniform1i(location.uRibbons, 0);
    gl.enable(gl.BLEND);
    gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
    gl.clearColor(0, 0, 0, 0);
    gl.clearStencil(0);
    gl.clear(gl.COLOR_BUFFER_BIT | gl.STENCIL_BUFFER_BIT);
    // Each ribbon marks the pixels it draws with its own reference and skips any it has already
    // drawn: a fold or a margin over its own body blends once. Other ribbons draw over it freely.
    gl.enable(gl.STENCIL_TEST);
    gl.stencilOp(gl.KEEP, gl.KEEP, gl.REPLACE);
    ranges.forEach(([from, count], i) => {
      const ref = (i % 255) + 1;
      if (i > 0 && ref === 1) gl.clear(gl.STENCIL_BUFFER_BIT);
      gl.stencilFunc(gl.NOTEQUAL, ref, 0xff);
      gl.drawElements(gl.TRIANGLES, count, gl.UNSIGNED_INT, from * 4);
    });
    gl.disable(gl.STENCIL_TEST);
    gl.bindVertexArray(null);
    // The viewport is the shared canvas's top-left corner (GL counts y from the bottom).
    output!.drawImage(
      p.canvas,
      0,
      0,
      backingWidth,
      backingHeight,
      0,
      0,
      backingWidth,
      backingHeight,
    );
  }

  const redraw = () => {
    if (last) draw(last);
  };
  clients.add(redraw);
  return {
    resize,
    draw,
    destroy() {
      clients.delete(redraw);
      output!.clearRect(0, 0, canvas.width, canvas.height);
    },
  };
}

/**
 * One liquid canvas for ribbons. Ribbons spring to new ends (a resize snaps them), pour in from
 * their source on entrance and when they first appear, and ease between lit and graphite and in
 * and out of focus; `onFrame` receives every ribbon as drawn. It draws only while something moves.
 * Layouts are in plot px; the canvas reaches `bleed` px past the plot so blooms fade out.
 * `available` is false without WebGL2: draw `ribbonPath` flat instead.
 */
export function useLiquidRibbons({
  theme,
  layout,
  onFrame,
  replay = 0,
  bleed = 20,
}: {
  theme: Theme;
  layout: (width: number, height: number) => LiquidRibbon[];
  onFrame?: (ribbons: LiquidRibbonFrame[], width: number, height: number) => void;
  replay?: number;
  bleed?: number;
}) {
  const box = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [available, setAvailable] = useState(true);
  const live = useRef({ theme, replay, layout, onFrame, wake: () => {} });

  useEffect(() => {
    Object.assign(live.current, { theme, replay, layout, onFrame });
    live.current.wake();
  });

  useEffect(() => {
    const surface = canvas.current,
      root = box.current;
    if (!surface || !root) return;
    const renderer = createLiquidRibbons(surface);
    if (!renderer) {
      setAvailable(false);
      return;
    }
    const shared = live.current;
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let width = 0,
      height = 0,
      sized = "";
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
      redraw();
    });
    observer.observe(root);
    type Spring = { value: number; velocity: number };
    const state = new Map<string, { ends: Spring[]; lit: number; focus: number; born: number }>();
    const step = (s: Spring, target: number, dt: number) => {
      for (let k = 0, n = substeps(dt); k < n; k++) {
        s.velocity += (110 * (target - s.value) - 21 * s.velocity) * (dt / n);
        s.value += s.velocity * (dt / n);
      }
      if (Math.abs(target - s.value) < 0.0004 && Math.abs(s.velocity) < 0.004) {
        s.value = target;
        s.velocity = 0;
        return false;
      }
      return true;
    };
    // Drawn only near the screen, looping only on it; the entrance pours once it is a third in
    // view, on a clock held while it is away.
    const presence = chartPresence(root, () => wake(), { redraw });
    let replayed = shared.replay,
      start = presence.clock(performance.now()),
      raf = 0,
      last = 0;

    function frame(frameTime: number) {
      raf = 0;
      if (!width || !height) return;
      if (!presence.active) {
        last = 0;
        return;
      }
      const now = presence.clock(frameTime);
      // The real time since the last frame; past a quarter second (or in a settled frame, for
      // print and export) the motion lands at its end instead of playing in slow motion.
      const { dt, snap } = frameDelta(now, last);
      const jump = snap || presence.settling;
      last = now;
      if (shared.replay !== replayed) {
        replayed = shared.replay;
        start = now;
        state.clear();
      }
      const elapsed = (now - start) / 1000;
      const size = `${width}x${height}`;
      const resized = size !== sized;
      sized = size;
      let moving = false;
      const seen = new Set<string>();
      const frames: LiquidRibbonFrame[] = shared.layout(width, height).map((ribbon) => {
        seen.add(ribbon.key);
        const target = [
          ribbon.source[0],
          ribbon.source[1],
          ribbon.target[0],
          ribbon.target[1],
          ribbon.head ?? 0,
        ];
        const lit = ribbon.lit ?? 1,
          focus = ribbon.focus ?? 0;
        let s = state.get(ribbon.key);
        if (!s) {
          // Ribbons that arrive after the entrance pour in on their own.
          s = {
            ends: target.map((value) => ({ value, velocity: 0 })),
            lit,
            focus,
            born: !presence.settling && elapsed > 1.4 + (ribbon.delay ?? 0) ? elapsed : 0,
          };
          state.set(ribbon.key, s);
        }
        if (reduced || resized || jump) {
          s.ends.forEach((g, i) => {
            g.value = target[i];
            g.velocity = 0;
          });
        } else
          s.ends.forEach((g, i) => {
            if (step(g, target[i], dt)) moving = true;
          });
        if (reduced || jump) {
          s.lit = lit;
          s.focus = focus;
        } else {
          s.lit += (lit - s.lit) * (1 - Math.exp(-11 * dt));
          s.focus += (focus - s.focus) * (1 - Math.exp(-11 * dt));
          if (Math.abs(lit - s.lit) > 0.004 || Math.abs(focus - s.focus) > 0.004) moving = true;
          else {
            s.lit = lit;
            s.focus = focus;
          }
        }
        const fill = reduced
          ? 1
          : s.born
            ? easeOut((elapsed - s.born) / 0.7)
            : easeOut((elapsed - ENTER.delay - (ribbon.delay ?? 0)) / ENTER.mark);
        if (fill < 1) moving = true;
        const e = s.ends.map((g) => g.value);
        return {
          ...ribbon,
          source: [e[0], e[1]] as const,
          target: [e[2], e[3]] as const,
          head: e[4],
          lit: s.lit,
          focus: s.focus,
          fill,
        };
      });
      for (const key of state.keys()) if (!seen.has(key)) state.delete(key);
      renderer!.draw({ theme: shared.theme, ribbons: frames, shift: offset });
      shared.onFrame?.(frames, width, height);
      if (moving && presence.running) raf = requestAnimationFrame(frame);
      else last = 0;
    }
    function wake() {
      if (!raf) raf = requestAnimationFrame(frame);
    }
    /** Draws a frame now: after a resize (which clears the canvas), and for print and export. */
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
      presence.stop();
      renderer.destroy();
      shared.wake = () => {};
    };
    // The bleed is fixed for the canvas's life.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return { box, canvas, available };
}
