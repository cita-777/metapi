// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { Stats } from './ManagementUi';

afterEach(cleanup);

const unbroken = 'InferenceCluster0123456789'.repeat(5);

it('keeps the full text of long stat values and hints on hover', () => {
  const route = `跨区路由 Route ${unbroken}`;
  const site = `星云样本站点 AP-East ${unbroken}`;
  render(
    <Stats
      items={[
        { label: 'Token 用量', value: 1_000_000_000_000, hint: `Nebula推理模型${unbroken}` },
        { label: '累计费用', value: '¥999,999,999.99', hint: site },
        { label: '单位价格', value: String(0.12345678901234567) },
        { label: '路由', value: route },
      ]}
    />,
  );

  // 数字按紧凑格式显示，悬停看到完整整数。
  expect(screen.getByTitle('1,000,000,000,000').textContent).toBe('1.00T');
  // 调用方预先格式化的长文本整段保留在 title 中。
  for (const text of ['¥999,999,999.99', '0.12345678901234566', route, site, `Nebula推理模型${unbroken}`]) {
    expect(screen.getByTitle(text).textContent).toBe(text);
  }
});

it('prefers the caller title, such as an exact amount behind a compact one', () => {
  render(<Stats items={[{ label: '累计消费', value: '$1.00B', title: '$999,999,999.99' }, { label: '已启用', value: 3 }]} />);

  expect(screen.getByTitle('$999,999,999.99').textContent).toBe('$1.00B');
  expect(screen.queryByTitle('$1.00B')).toBeNull();
  expect(screen.getByTitle('3').textContent).toBe('3');
});
