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
import { pixelRatio } from "@/components/liquid-charts/liquid/core/render-scale";
import type { Theme } from "@/components/liquid-charts/liquid/glass/liquid-glass";
import { sizeCanvas } from "@/components/liquid-charts/liquid/core/presence";

/**
 * The request spectrum's light: one full-screen pass draws every needle from two small textures.
 *
 * `density` is buckets × bins (how many requests landed at each latency, 0–1 against the busiest
 * bin). `meta` holds, per bucket, the fastest and slowest positions, the median and the error
 * share. A needle runs from fastest to slowest; it is widest and brightest where requests are
 * densest, so it tapers to fine tips at the outliers. Colour follows latency on the scale (cool
 * where requests are fast, hot where they are slow), neighbouring needles' light pools into a
 * soft cloud, and errors light the slow tip. This is emissive, not glass: colours stay exact.
 */

export type SpectrumScene = {
  theme: Theme;
  /** Plot rect inside the canvas, CSS px. */
  plot: { left: number; top: number; right: number; bottom: number };
  count: number;
  bins: number;
  /** count × bins densities, bucket-major (bucket * bins + bin). */
  density: Float32Array;
  /** Per bucket: [fastest, slowest, median] positions on the scale (0–1) and error share. */
  meta: Float32Array;
  /** Fractional bucket offset, for smooth scrolling while live. */
  scroll?: number;
  active?: number | null;
  /** Entrance, 0–1: needles grow out from their medians. */
  reveal?: number;
  /** Scale positions where colour is fully cool, and fully hot. */
  cool: number;
  hot: number;
};

const vertexSource = `#version 300 es
in vec2 position;
void main() { gl_Position = vec4(position, 0., 1.); }`;

const fragmentSource = `#version 300 es
precision highp float;
uniform vec2 uSize;
uniform float uRatio;
uniform vec4 uPlot;
uniform float uCount;
uniform float uBins;
uniform float uScroll;
uniform float uActive;
uniform float uReveal;
uniform float uTheme;
uniform float uCool;
uniform float uHot;
uniform sampler2D uDensity;
uniform sampler2D uMeta;
out vec4 outputColour;

// Coverage of an outline at signed distance d (CSS px, positive inside): a box one device px wide,
// so a needle's sides are as crisp as a vector edge at any pixel ratio.
float cover(float d) { return clamp(.5 + d * uRatio, 0., 1.); }

// Density, log-compressed so a sparse slow tail still shows as light, not just the busy core.
float densityAt(float bucket, float v) {
  if (bucket < 0. || bucket > uCount - 1. || v < 0. || v > 1.) return 0.;
  float d = texture(uDensity, vec2((bucket + .5) / uCount, v)).r;
  return log(1. + 36. * d) / log(37.);
}
vec4 metaAt(float bucket) {
  return texture(uMeta, vec2((clamp(bucket, 0., uCount - 1.) + .5) / uCount, .5));
}
// Cool blue through violet to hot pink, by position on the latency scale.
vec3 spectrum(float v, float light) {
  float t = clamp((v - uCool) / max(uHot - uCool, .001), 0., 1.);
  vec3 cool = mix(vec3(.28, .47, 1.), vec3(.2, .38, .92), light);
  vec3 mid = mix(vec3(.58, .38, 1.), vec3(.45, .28, .9), light);
  vec3 hot = mix(vec3(1., .32, .66), vec3(.9, .2, .52), light);
  return t < .5 ? mix(cool, mid, t * 2.) : mix(mid, hot, t * 2. - 1.);
}
// How much of a bucket's needle is revealed at height v during the entrance.
float revealed(vec4 m, float v) {
  float reach = max(m.y - m.z, m.z - m.x) + .02;
  return smoothstep(uReveal * reach + .004, uReveal * reach - .004, abs(v - m.z));
}

void main() {
  vec2 p = vec2(gl_FragCoord.x / uRatio, uSize.y - gl_FragCoord.y / uRatio);
  float light = step(.5, uTheme);
  float plotW = uPlot.z - uPlot.x, plotH = uPlot.w - uPlot.y;
  float pitch = plotW / max(uCount - 1., 1.);
  float b = (p.x - uPlot.x) / pitch + uScroll;
  float v = (uPlot.w - p.y) / plotH;
  float i = floor(b + .5);
  float dx = (b - i) * pitch;

  // The needle under this pixel.
  vec4 m = metaAt(i);
  float d = densityAt(i, v) * revealed(m, v);
  // Widest where requests are densest, so each needle tapers to fine tips at its outliers.
  float halfWidth = mix(.25, 1., d) * min(pitch * .32, 2.3);
  // The side's half-coverage point stays where it was (.1 px past halfWidth), so a needle keeps its
  // weight; only the cut narrows to one device px.
  float core = cover(halfWidth + .1 - abs(dx)) * smoothstep(.02, .1, d);
  float focus = uActive < 0. ? 1. : (abs(i - uActive) < .5 ? 1.3 : .36);
  float needle = core * pow(d, .7) * 1.15 * focus;
  // A white-hot centre line on dark cards, like light through a slit.
  float heat = smoothstep(halfWidth * .55 + .4, 0., abs(dx)) * core * d * focus;

  // Neighbouring needles' light pooling into a cloud.
  float sigma = 15.;
  float cloud = 0.;
  for (int k = -7; k <= 7; k++) {
    float j = i + float(k);
    vec4 mj = metaAt(j);
    float dj = (densityAt(j, v) + .6 * densityAt(j, v + .035) + .6 * densityAt(j, v - .035)) / 2.2;
    dj *= revealed(mj, v);
    float ox = dx - float(k) * pitch;
    float focusJ = uActive < 0. ? 1. : (abs(j - uActive) < .5 ? 1.1 : .5);
    cloud += dj * exp(-ox * ox / (2. * sigma * sigma)) * focusJ;
  }
  cloud = 1. - exp(-cloud * .4);

  // Errors light the slow tip.
  float tipY = uPlot.w - m.y * plotH;
  float sparkDistance = length(vec2(dx, p.y - tipY));
  float spark = m.w > .0005
    ? exp(-sparkDistance * sparkDistance / (6. + 40. * m.w)) * min(m.w * 22., 1.) * revealed(m, m.y) * focus
    : 0.;

  vec3 colour = spectrum(v, light);
  vec3 hot = mix(vec3(1., .42, .5), vec3(.92, .2, .3), light);
  // Dark cards: light adds up. Light cards: ink with a tinted mist, so nothing washes out.
  float glow = cloud * mix(.46, .16, light);
  float a = clamp(needle * mix(1., .95, light) + glow + spark * .9, 0., 1.);
  vec3 lit = colour * (needle + glow) + hot * spark * .9;
  lit += vec3(.42) * heat * (1. - light);
  float inside = step(uPlot.y - 30., p.y) * step(p.y, uPlot.w + 30.);
  a *= inside;
  lit *= inside;
  float noise = fract(52.9829189 * fract(dot(gl_FragCoord.xy, vec2(.06711056, .00583715)))) - .5;
  outputColour = vec4(min(lit, vec3(1.)) + noise / 255. * a, a);
}`;

const NAMES = [
  "uSize",
  "uRatio",
  "uPlot",
  "uCount",
  "uBins",
  "uScroll",
  "uActive",
  "uReveal",
  "uTheme",
  "uCool",
  "uHot",
  "uDensity",
  "uMeta",
];

type Painter = {
  gl: WebGL2RenderingContext;
  canvas: HTMLCanvasElement;
  program: WebGLProgram;
  location: Record<string, WebGLUniformLocation | null>;
  /** Bumped when the context is restored, so clients rebuild their textures. */
  generation: number;
};

function contextFor(canvas: HTMLCanvasElement) {
  try {
    return canvas.getContext("webgl2", { alpha: true, premultipliedAlpha: true, antialias: false });
  } catch {
    return null;
  }
}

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
      console.warn("Request spectrum shader:", gl.getShaderInfoLog(shader));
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

function painterFor(canvas: HTMLCanvasElement): Painter | null {
  const gl = contextFor(canvas);
  const built = gl && build(gl);
  return gl && built ? { gl, canvas, ...built, generation: 0 } : null;
}

/* Every spectrum on a page shares one context and copies its frame out to its own 2D canvas, so
 * a page of live charts never meets the browser's cap on WebGL contexts. */
const painters = new WeakMap<Document, Painter | null>();
const clients = new Set<() => void>();

function sharedPainter(doc: Document): Painter | null {
  if (painters.has(doc)) return painters.get(doc) ?? null;
  const surface = doc.createElement("canvas");
  const painter = painterFor(surface);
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
 * first `createSpectrumRenderer(canvas)` call), so the shared surface kept that chart's detached
 * page alive for the life of the document. */
const surfacePainters = new WeakMap<EventTarget, Painter>();
function onContextLost(event: Event) {
  event.preventDefault();
}
function onContextRestored(event: Event) {
  const painter = event.currentTarget ? surfacePainters.get(event.currentTarget) : undefined;
  const built = painter && build(painter.gl);
  if (!painter || !built) return;
  Object.assign(painter, built);
  painter.generation++;
  clients.forEach((redraw) => redraw());
}

/** A spectrum renderer for `canvas`. Shared (the default) draws through one context per page into
 * a plain 2D canvas; otherwise the canvas owns its context. Returns null without WebGL2, and the
 * chart then draws flat. */
export function createSpectrumRenderer(canvas: HTMLCanvasElement, { shared = true } = {}) {
  const painter = shared ? sharedPainter(canvas.ownerDocument) : painterFor(canvas);
  const output = shared && painter ? canvas.getContext("2d") : null;
  if (!painter || (shared && !output)) return null;
  const p = painter;
  const gl = p.gl;
  let density: WebGLTexture | null = null,
    meta: WebGLTexture | null = null,
    generation = -1,
    width = 1,
    height = 1,
    ratio = 1,
    uploaded: Float32Array | null = null,
    uploadedMeta: Float32Array | null = null,
    columns: Float32Array = new Float32Array(0),
    last: SpectrumScene | null = null;

  /** This chart's textures live in the painter's context; rebuild them after a restore. */
  function textures() {
    if (generation === p.generation && density && meta) return;
    density = gl.createTexture();
    meta = gl.createTexture();
    for (const [texture, filter] of [
      [density, gl.LINEAR],
      [meta, gl.NEAREST],
    ] as const) {
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, filter);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, filter);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
      gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    }
    uploaded = uploadedMeta = null;
    generation = p.generation;
  }

  function resize(nextWidth: number, nextHeight: number) {
    ratio = pixelRatio(2);
    width = nextWidth;
    height = nextHeight;
    // A lost context can't repaint until the restore: keep the picture through the resize.
    sizeCanvas(
      canvas,
      Math.max(1, Math.round(width * ratio)),
      Math.max(1, Math.round(height * ratio)),
      !!output && gl.isContextLost(),
    );
    canvas.style.width = `${width}px`;
    canvas.style.height = `${height}px`;
  }

  function draw(scene: SpectrumScene) {
    last = scene;
    if (gl.isContextLost() || scene.count < 1) return;
    textures();
    // Densities go up bin-major (one texture row per bin) so the GPU filters along latency.
    gl.activeTexture(gl.TEXTURE0);
    gl.bindTexture(gl.TEXTURE_2D, density);
    if (scene.density !== uploaded) {
      if (columns.length !== scene.count * scene.bins)
        columns = new Float32Array(scene.count * scene.bins);
      for (let bucket = 0; bucket < scene.count; bucket++)
        for (let bin = 0; bin < scene.bins; bin++)
          columns[bin * scene.count + bucket] = scene.density[bucket * scene.bins + bin];
      gl.texImage2D(
        gl.TEXTURE_2D,
        0,
        gl.R16F,
        scene.count,
        scene.bins,
        0,
        gl.RED,
        gl.FLOAT,
        columns,
      );
      uploaded = scene.density;
    }
    gl.activeTexture(gl.TEXTURE1);
    gl.bindTexture(gl.TEXTURE_2D, meta);
    if (scene.meta !== uploadedMeta) {
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA16F, scene.count, 1, 0, gl.RGBA, gl.FLOAT, scene.meta);
      uploadedMeta = scene.meta;
    }
    const backingWidth = canvas.width,
      backingHeight = canvas.height;
    if (output) {
      // The shared surface only grows; each client renders into its bottom-left corner.
      if (p.canvas.width < backingWidth) p.canvas.width = backingWidth;
      if (p.canvas.height < backingHeight) p.canvas.height = backingHeight;
    }
    gl.viewport(0, 0, backingWidth, backingHeight);
    gl.useProgram(p.program);
    const { location } = p;
    gl.uniform1i(location.uDensity, 0);
    gl.uniform1i(location.uMeta, 1);
    gl.uniform2f(location.uSize, width, height);
    gl.uniform1f(location.uRatio, ratio);
    const { plot } = scene;
    gl.uniform4f(location.uPlot, plot.left, plot.top, plot.right, plot.bottom);
    gl.uniform1f(location.uCount, scene.count);
    gl.uniform1f(location.uBins, scene.bins);
    gl.uniform1f(location.uScroll, scene.scroll ?? 0);
    gl.uniform1f(location.uActive, scene.active ?? -1);
    gl.uniform1f(location.uReveal, scene.reveal ?? 1);
    gl.uniform1f(location.uTheme, scene.theme === "light" ? 1 : 0);
    gl.uniform1f(location.uCool, scene.cool);
    gl.uniform1f(location.uHot, scene.hot);
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    if (output) {
      output.clearRect(0, 0, backingWidth, backingHeight);
      output.drawImage(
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
    }
  }

  const redraw = () => {
    if (last) draw(last);
  };
  if (shared) clients.add(redraw);
  return {
    resize,
    draw,
    destroy() {
      clients.delete(redraw);
      gl.deleteTexture(density);
      gl.deleteTexture(meta);
      if (!shared) gl.deleteProgram(p.program);
    },
  };
}
