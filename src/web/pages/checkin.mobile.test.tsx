// @vitest-environment jsdom
import { act } from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { buttonByText, renderPage } from '../test-utils/renderer.js';
import CheckinLog from './CheckinLog.js';

const checkinTime = '2026-03-19T12:00:00Z';

vi.mock('../api.js', () => ({
  api: {
    getCheckinLogs: async () => [
      { id: 1, accounts: { username: 'alpha' }, status: 'success', createdAt: checkinTime },
      {
        id: 2, accounts: { username: 'beta' }, status: 'failed', createdAt: checkinTime,
        message: '需要重新登录', outcomeLabel: '会话失效',
      },
    ],
  },
}));

beforeEach(() => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(new Date(checkinTime));
  vi.stubGlobal('innerWidth', 390);
});
afterEach(() => vi.useRealTimers());

it('手机筛选抽屉能按状态过滤签到记录', async () => {
  const page = await renderPage(<CheckinLog />);
  expect(page.querySelectorAll('.mobile-card')).toHaveLength(2);
  await act(async () => buttonByText(page, '筛选').click());
  const sheet = document.querySelector('[role="dialog"]')!;
  expect(sheet.textContent).toContain('筛选签到记录');
  await act(async () => buttonByText(sheet, '失败 1').click());
  const cards = page.querySelectorAll('.mobile-card');
  expect(cards).toHaveLength(1);
  expect(cards[0].textContent).toContain('beta');
});

it('签到卡头显示账号与状态，卡尾可展开该记录的原始信息', async () => {
  const page = await renderPage(<CheckinLog />);
  const card = Array.from(page.querySelectorAll('.mobile-card')).find((item) => item.textContent?.includes('beta'))!;
  expect(card.querySelector('.mobile-card-header')?.textContent).toBe('beta失败');
  expect(card.textContent).not.toContain('需要重新登录');
  await act(async () => buttonByText(card.querySelector('.mobile-card-footer-actions')!, '详情').click());
  expect(card.textContent).toContain('需要重新登录');
});
