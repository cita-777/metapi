import { expect, it } from 'vitest';
import { alluvialLayout, alluvialSlices, traceOf } from './alluvial-layout';

it('lays out real stage-qualified categories without interpreting name delimiters', () => {
  const layout = alluvialLayout([
    { path: ['0:new-api', '1:OpenAI', '2:成功'], value: 2 },
    { path: ['0:new-api', '1:OpenAI', '2:失败'], value: 1 },
  ], 3, { width: 600, height: 300 });
  expect(layout.totals).toEqual([3, 3, 3]);
  expect(layout.links.map((link) => [layout.nodes[link.source].key, layout.nodes[link.target].key, link.value])).toEqual([
    ['0:new-api', '1:OpenAI', 3],
    ['1:OpenAI', '2:成功', 2],
    ['1:OpenAI', '2:失败', 1],
  ]);
  const trace = traceOf(layout, { link: 1 });
  expect(layout.paths.map((_, index) => trace(index))).toEqual([true, false]);
  expect(alluvialSlices(layout, 'outcome', trace).filter((slice) => slice.traced).map((slice) => slice.value)).toEqual([2, 2]);
});

it('keeps distinct flow names containing greater-than signs separate', () => {
  const layout = alluvialLayout([
    { path: ['a>b', 'c'], value: 2 },
    { path: ['a', 'b>c'], value: 3 },
  ], 2, { width: 400, height: 200 });
  expect(layout.links).toHaveLength(2);
  expect(new Set(alluvialSlices(layout).map((slice) => slice.key)).size).toBe(2);
  expect(layout.links.map((link) => link.value)).toEqual([2, 3]);
});
