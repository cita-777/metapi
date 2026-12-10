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
  useFlatMarks,
  type BarFrame,
  type BarMark,
  type DotFrame,
  type DotMark,
  type Theme,
} from "@/components/liquid-charts/liquid/core";
import { cssModule } from "@/components/liquid-charts/liquid/core/css-module";
import { useBarMarks } from "@/components/liquid-charts/liquid/glass";
import { useFlatDots } from "@/components/liquid-charts/liquid/beads";
import { useDotMarks } from "@/components/liquid-charts/liquid/dots";
import { useEffect, useRef, useState } from "react";
import "./relations.css";

const styles = cssModule(undefined, "lc-relations-");

type Layer<M, F> = {
  theme: Theme;
  replay: number;
  layout: (width: number, height: number) => M[];
  onFrame?: (marks: F[], width: number, height: number) => void;
  /** Draw flat (forced, or the style rules say so). */
  flat: boolean;
};

/**
 * Thin glass capsules (an alluvial's nodes) with a flat twin: glass while WebGL2 is there and the
 * style allows it, otherwise the same marks in SVG. The flat layer takes over marks already on
 * screen without replaying their entrance.
 */
export function CapsuleLayer({ flat, ...props }: Layer<BarMark, BarFrame>) {
  const [webgl, setWebgl] = useState(true);
  const shown = useRef(false);
  const useFlat = flat || !webgl;
  return (
    <>
      {webgl && !flat && (
        <GlassCapsules
          {...props}
          onFrame={(marks, w, h) => {
            if (marks.length) shown.current = true;
            props.onFrame?.(marks, w, h);
          }}
          onUnavailable={() => setWebgl(false)}
        />
      )}
      {useFlat && <FlatCapsules {...props} handover={shown} />}
    </>
  );
}

function GlassCapsules({
  onUnavailable,
  ...props
}: Omit<Layer<BarMark, BarFrame>, "flat"> & { onUnavailable: () => void }) {
  const { box, canvas, available } = useBarMarks({ ...props, depth: 0.7, bevel: 3 });
  useEffect(() => {
    if (!available) onUnavailable();
  }, [available, onUnavailable]);
  return (
    <div ref={box} className={styles.box}>
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
    </div>
  );
}

function FlatCapsules({
  handover,
  ...props
}: Omit<Layer<BarMark, BarFrame>, "flat"> & { handover: { readonly current: boolean } }) {
  const { box, svg } = useFlatMarks({ ...props, radius: 2.5, entrance: handover });
  return (
    <div ref={box} className={styles.box}>
      <svg ref={svg} className={styles.layer} aria-hidden="true" />
    </div>
  );
}

/** Round glass beads (an arc diagram's nodes) with a flat twin, as `CapsuleLayer`. */
export function BeadLayer({ flat, ...props }: Layer<DotMark, DotFrame>) {
  const [webgl, setWebgl] = useState(true);
  const useFlat = flat || !webgl;
  return (
    <>
      {webgl && !flat && <GlassBeads {...props} onUnavailable={() => setWebgl(false)} />}
      {useFlat && <FlatBeads {...props} />}
    </>
  );
}

function GlassBeads({
  onUnavailable,
  ...props
}: Omit<Layer<DotMark, DotFrame>, "flat"> & { onUnavailable: () => void }) {
  const { box, canvas, available } = useDotMarks(props);
  useEffect(() => {
    if (!available) onUnavailable();
  }, [available, onUnavailable]);
  return (
    <div ref={box} className={styles.box}>
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
    </div>
  );
}

function FlatBeads(props: Omit<Layer<DotMark, DotFrame>, "flat">) {
  const { box, canvas } = useFlatDots({ ...props, alpha: 1 });
  return (
    <div ref={box} className={styles.box}>
      <canvas ref={canvas} className={styles.canvas} aria-hidden="true" />
    </div>
  );
}
