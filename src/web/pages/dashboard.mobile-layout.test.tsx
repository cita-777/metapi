// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { enclosingGrid, renderPage, resizeViewport } from '../test-utils/renderer.js';
import Dashboard from './Dashboard.js';

vi.mock('../api.js', () => ({
  api: {
    getDashboardSnapshot: async () => ({ todayCheckin: {}, proxy24h: {} }),
    getDashboardInsights: async () => ({ modelAnalysis: null }),
    getSiteSnapshot: async () => ({ sites: [], distribution: [], trend: [] }),
  },
}));

vi.mock('../components/charts/SiteDistributionChart.js', () => ({ default: () => <figure aria-label="站点分布" /> }));
vi.mock('../components/charts/SiteTrendChart.js', () => ({ default: () => <figure aria-label="站点趋势" /> }));

it('窄屏将两张站点图表和分析区侧栏分别叠成单列', async () => {
  const page = await renderPage(<Dashboard />);
  const charts = enclosingGrid(page.querySelector('[aria-label="站点分布"]')!);
  expect(charts.contains(page.querySelector('[aria-label="站点趋势"]'))).toBe(true);
  const analysis = enclosingGrid(page.querySelector('.dashboard-site-info')!);
  expect(analysis.textContent).toContain('模型数据分析');
  expect(charts.style.gridTemplateColumns).toBe('repeat(2, minmax(0, 1fr))');
  expect(analysis.style.gridTemplateColumns).toBe('minmax(0, 1fr) 300px');

  await resizeViewport(390);
  expect(charts.style.gridTemplateColumns).toBe('minmax(0, 1fr)');
  expect(analysis.style.gridTemplateColumns).toBe('minmax(0, 1fr)');
});
