// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { buttonByText, enclosingGrid, renderPage, resizeViewport } from '../test-utils/renderer.js';
import Settings from './Settings.js';

vi.mock('../api.js', () => ({
  api: {
    getAuthInfo: async () => ({ masked: 'sk-****' }),
    getRuntimeSettings: async () => ({ checkinCron: '0 8 * * *' }),
    getRuntimeDatabaseConfig: async () => ({ active: { dialect: 'postgres' } }),
    getBrandList: async () => ({ brands: [] }),
    getModelTokenCandidates: async () => ({ models: {} }),
    getUpdateCenterStatus: async () => ({ supported: false, config: { enabled: false, autoCheck: false, channel: 'stable' } }),
  },
}));

it('窄屏将签到方式、Cron 和数据库连接字段从多列收为一列', async () => {
  const page = await renderPage(<Settings />);
  const schedule = enclosingGrid(buttonByText(page, '测试一次签到'));
  const cron = enclosingGrid(page.querySelector('input[value="0 8 * * *"]')!);
  const database = enclosingGrid(page.querySelector('input[placeholder="Host (required)"]')!);
  const columns = () => [schedule, cron, database].map((grid) => grid.style.gridTemplateColumns);
  expect(columns()).toEqual(['180px 180px auto', '1fr 1fr', '1fr 1fr 1fr']);

  await resizeViewport(390);
  expect(columns()).toEqual(['1fr', '1fr', '1fr']);
});
