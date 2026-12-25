// @vitest-environment jsdom
import { screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { CalendarHeatmap } from './calendar-heatmap';

setupPageTests();

const heatmap = (locale: string) => (
  <CalendarHeatmap
    locale={locale}
    data={[
      { date: '2026-11-30', value: 1 },
      { date: '2026-12-07', value: 5 },
    ]}
    from="2026-10-01"
    to="2026-12-31"
    config={{ value: { label: '用量', colors: { light: ['#111111'], dark: ['#eeeeee'] } } }}
    scale={{ kind: 'sequential', key: 'value' }}
    label="每日用量"
  />
);

it('中文界面的日期写成中文', () => {
  const view = renderPage(heatmap('zh-CN'));
  expect(screen.getAllByText(/2026年12月7日/).length).toBeGreaterThan(0);
  expect(view.container.textContent).not.toMatch(/December|Monday/);
});

it('英文界面的日期写成英文', () => {
  const view = renderPage(heatmap('en-US'));
  expect(view.container.textContent).toMatch(/Dec/);
  expect(view.container.textContent).not.toMatch(/12月/);
});
