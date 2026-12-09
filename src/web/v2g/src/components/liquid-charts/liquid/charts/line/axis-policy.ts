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
import { namedVisibility } from "@/components/liquid-charts/liquid/core/labels";
import { textWidth, TYPE, xLabelVisibility } from "./layout";

/** The native Line Axes date-label policy, with coordinates supplied by the owner. */
export function lineTimeLabelPlan({
  names,
  width,
  plotBottom,
  step,
  position,
  active,
  shown,
}: {
  names: readonly string[];
  width: number;
  plotBottom: number;
  step: number;
  position: (index: number) => number;
  active: number | null;
  shown: readonly [number, number];
}) {
  const [lo, hi] = shown;
  const widest = names.reduce((w, name) => Math.max(w, textWidth(name, TYPE.micro)), 0);
  const inView = names.slice(lo, hi + 1);
  // Labels are thinned over the points in view, counted back from the last of them; names the host
  // left empty were thinned on purpose, so the named ones show where they have room.
  const window =
    inView.some((name) => !name) && inView.some(Boolean)
      ? namedVisibility(
          inView,
          (a, b) =>
            Math.abs(b - a) * step >=
            (textWidth(inView[a], TYPE.micro) + textWidth(inView[b], TYPE.micro)) / 2 + 14,
        )
      : xLabelVisibility(
          hi - lo + 1,
          step,
          widest,
          active !== null && active >= lo && active <= hi ? active - lo : null,
        );
  const visible = names.map((_, i) => i >= lo && i <= hi && window[i - lo]);
  return names.map((name, i) => {
    if (!visible[i]) return null;
    const w = textWidth(name, TYPE.micro);
    const left = Math.max(2, Math.min(width - w - 2, position(i) - w / 2));
    return { index: i, name, active: i === active, left, top: plotBottom + 10 };
  });
}
