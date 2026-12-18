import { expect, it } from 'vitest';
import { barInsets, rowNameColumn, textWidth, TYPE } from './layout';

const unbroken = `Nebula推理模型${'InferenceCluster0123456789'.repeat(5)}`;

it('keeps short row names whole and caps long ones at a share of the frame', () => {
  const short = ['gpt-4o-mini', 'nebula-chat-1'];
  const estimate = Math.ceil(Math.max(...short.map((name) => textWidth(name, TYPE.label))));
  expect(rowNameColumn(short, 1200)).toBe(estimate);
  // 页面实测宽度优先于估算。
  expect(rowNameColumn(short, 1200, 92)).toBe(92);
  // 超长名称最多占图表宽度的 40%，极窄时保底 48px。
  expect(rowNameColumn([unbroken], 256)).toBe(102);
  expect(rowNameColumn([unbroken], 1176, 1038)).toBe(470);
  expect(rowNameColumn([unbroken], 60)).toBe(48);
});

it('leaves the bars room in a narrow frame however long the row names are', () => {
  const width = 256;
  const input = {
    layout: 'horizontal',
    ticks: [],
    categories: [unbroken],
    labels: 'all',
    valueLabel: '48,200',
  } as const;
  const estimated = barInsets(input);
  const fitted = barInsets({ ...input, nameColumn: rowNameColumn(input.categories, width) });
  // 不限宽时名称列本身就超过图表宽度，柱体被挤出卡片。
  expect(estimated.left + estimated.right).toBeGreaterThan(width);
  expect(fitted.left).toBe(102 + 16);
  expect(width - fitted.left - fitted.right).toBeGreaterThan(width / 4);
  // 竖向柱图不受名称列影响。
  expect(barInsets({ ...input, layout: 'vertical', nameColumn: 10 })).toEqual(barInsets({ ...input, layout: 'vertical' }));
});
