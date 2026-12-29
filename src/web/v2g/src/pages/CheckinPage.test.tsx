// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { settings } from '@/demo/fixtures/settings';
import { listCheckins } from '@/demo/activity';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import { persistAuthSession } from '../../../authSession';
import type { CheckinItem } from '../../../domain/operationsContracts';
import CheckinPage from './CheckinPage';
import { punchCard } from './checkin/checkinPresentation';

setupPageTests();

const LIST = 'GET /api/checkin/logs';

function record(value: Partial<CheckinItem> = {}): CheckinItem {
  const id = value.id ?? 1;
  return {
    id,
    accountId: id,
    accountName: `账号 ${id}`,
    siteId: 1,
    siteName: '甲站',
    identityRevision: 0,
    status: 'success',
    message: '签到成功',
    reward: null,
    createdAt: '2026-01-02T03:04:05.000Z',
    presetId: null,
    rewardKind: null,
    verificationState: null,
    canRetry: true,
    ...value,
  };
}

const member = (id: number) =>
  account({
    id,
    displayName: `账号 ${id}`,
    credentialMode: 'session',
    checkinEnabled: true,
    capabilities: { canCheckin: true, canRefreshBalance: true, proxyOnly: false },
  });

function serve(items: CheckinItem[], { retry = [] as number[], accounts = [member(1), member(2)], runtime = {} } = {}) {
  const count = (status: string) => items.filter((item) => item.status === status).length;
  server.on({
    [LIST]: ({ query }: { query: URLSearchParams }) => {
      const id = Number(query.get('accountId'));
      const shown = id ? items.filter((item) => item.accountId === id) : items;
      return {
        items: shown,
        total: shown.length,
        limit: 50,
        offset: 0,
        summary: { success: count('success'), failed: count('failed'), skipped: count('skipped') },
        retryAccountIds: retry,
      };
    },
    'GET /api/accounts': { generatedAt: '2026-01-01T00:00:00Z', accounts },
    'GET /api/sites': [site({ id: 1, name: '甲站' })],
    'GET /api/settings/runtime': { ...settings, checkinEnabled: true, ...runtime },
    'GET /api/checkin-presets': [{ id: 'daily', label: '每日签到', platform: 'new-api', automationMode: 'automatic', rewardKind: 'balance' }],
  });
}

const lastQuery = () => Object.fromEntries(server.requests(LIST).at(-1)!.query);

function freezeCardDate() {
  vi.useFakeTimers({ toFake: ['Date'], now: new Date(2026, 11, 24, 12) });
  // 会话过期时间也要基于打卡表的测试日期。
  persistAuthSession(undefined, 'checkin-test');
}

describe('签到记录', () => {
  it('打卡表有 5,000 个连接、30 天时，按全部 15 万格的最高奖励计算亮度', () => {
    const accounts = Array.from({ length: 5_000 }, (_, index) => member(index + 1));
    const days = Array.from({ length: 30 }, (_, index) => Date.UTC(2026, 0, index + 1));
    const rows = punchCard(accounts, [
      record({ id: 5_000, reward: '16', rewardKind: 'balance', createdAt: '2026-01-30T12:00:00Z' }),
      record({ id: 1, reward: '4', rewardKind: 'balance' }),
    ], days);
    expect(rows).toHaveLength(5_000);
    expect(rows[0]).toHaveLength(30);
    expect(rows[4_999]![29]).toMatchObject({ reward: 16, level: 1 });
    expect(rows[0]![1]).toMatchObject({ reward: 4, level: 0.5 });
    expect(rows[0]![0]).toMatchObject({ reward: 0, level: 0.6 });
  });

  it.each([
    [{ checkinScheduleMode: 'cron', checkinCron: '0 8 * * *' }, '每天 08:00 自动签到'],
    [{ checkinScheduleMode: 'interval', checkinIntervalHours: 6 }, '每 6 小时自动签到'],
    [{ checkinScheduleMode: 'cron', checkinCron: '0 8 * * 1-5' }, '按自定义时间自动签到'],
    [{ checkinEnabled: false }, '自动签到已关闭'],
  ])('标题旁写着什么时候自动签到', async (runtime, text) => {
    serve([record()], { runtime });
    renderPage(<CheckinPage />);
    const link = (await screen.findByTitle('修改签到时间')).closest('a')!;
    expect(link.textContent).toBe(text);
    expect(link.getAttribute('href')).toBe('/settings#schedule');
  });

  it('奖励按单位显示，没有核实的写明', async () => {
    serve([
      record({ id: 1, reward: '1.5', rewardKind: 'balance', verificationState: 'verified' }),
      record({ id: 2, reward: '120', rewardKind: 'points', verificationState: 'verified' }),
      record({ id: 3, reward: '2.76', verificationState: 'unverified' }),
    ]);
    renderPage(<CheckinPage />);
    const [balance, points, unverified] = await screen.findAllByRole('listitem');
    expect(balance!.textContent).toContain('+$1.50');
    expect(points!.textContent).toContain('+120积分');
    expect(within(unverified!).getByText('奖励未核实')).toBeTruthy();
  });

  it('同一个连接失败多次时，只在最近一次提供重试', async () => {
    serve(
      [
        record({ id: 11, accountId: 1, accountName: '账号 1', status: 'failed', message: '需要人机验证' }),
        record({ id: 10, accountId: 1, accountName: '账号 1', status: 'failed', message: '需要人机验证' }),
      ],
      { retry: [1] },
    );
    server.on({ 'POST /api/checkin/trigger/:id': { success: true } });
    renderPage(<CheckinPage />);
    fireEvent.click(await screen.findByRole('button', { name: '重试' }));
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/checkin/trigger/1']);
  });

  it('重试失败项只签到失败的连接；仍然失败时说明原因', async () => {
    serve([record({ id: 1, status: 'failed' }), record({ id: 2, status: 'failed' })], { retry: [1, 2] });
    server.on({ 'POST /api/checkin/trigger': reply(500, { message: '站点没有响应' }) });
    renderPage(<CheckinPage />);
    fireEvent.click(await screen.findByRole('button', { name: '重试失败项（2）' }));
    expect((await screen.findByRole('alert')).textContent).toContain('站点没有响应');
    expect(server.requests('POST /api/checkin/trigger')[0]!.body).toEqual({ accountIds: [1, 2] });
  });

  it('点打卡表只看这个连接，这时主按钮只签到它；再点一次恢复', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const ids = [1, 2, 3, 4, 5, 6];
    serve(ids.map((id) => record({ id, createdAt: new Date().toISOString() })), { accounts: ids.map(member) });
    server.on({ 'POST /api/checkin/trigger/:id': { success: true } });
    renderPage(<CheckinPage />);
    expect(await screen.findByRole('button', { name: '账号 3，今天，已签到' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /^账号 3/, pressed: false }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ accountId: '3' }));
    fireEvent.click(screen.getByRole('button', { name: '签到这个连接' }));
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/checkin/trigger/3']);
    fireEvent.click(screen.getByRole('button', { name: /^账号 3/, pressed: true }));
    expect(await screen.findByRole('button', { name: '全部签到' })).toBeTruthy();
  });

  it.each([1, 13])('有 %i 个连接时，读屏可按日期区分同一连接连续两天的签到', async (count) => {
    freezeCardDate();
    const rows = [23, 22].map((day) => record({ id: day, accountId: 1, createdAt: new Date(2026, 11, day, 8).toISOString() }));
    serve([], { accounts: Array.from({ length: count }, (_, index) => member(index + 1)) });
    server.on({ [LIST]: ({ query }: { query: URLSearchParams }) => listCheckins(rows, query) });
    renderPage(<CheckinPage />);
    const first = await screen.findByRole('button', { name: '账号 1，12/22，已签到' });
    expect(screen.getByRole('button', { name: '账号 1，12/23，已签到' })).not.toBe(first);
  });

  it('打卡表从一个月缩到两周后，Tab、Home 和方向键只在可见日期间移动', async () => {
    let resize = (_width: number) => {};
    vi.stubGlobal('ResizeObserver', class {
      constructor(private notify: (entries: { contentRect: { width: number } }[]) => void) {}
      observe(target: Element) {
        if (target.querySelector('[aria-label="每个连接每天的签到结果"]')) {
          resize = (width) => this.notify([{ contentRect: { width } }]);
        }
      }
      disconnect() {}
      unobserve() {}
    });
    vi.useFakeTimers({ toFake: ['Date'] });
    serve([record({ createdAt: new Date().toISOString() })], { accounts: [member(1)] });
    renderPage(<CheckinPage />);
    const today = await screen.findByRole('button', { name: '账号 1，今天，已签到' });
    const card = within(screen.getByRole('group', { name: '每个连接每天的签到结果' }));
    act(() => resize(0));
    const month = card.getAllByRole('button');
    expect(month).toHaveLength(30);
    fireEvent.keyDown(today, { key: 'Home' });
    expect(document.activeElement).toBe(month[0]);
    act(() => resize(480));
    const visible = card.getAllByRole('button');
    expect(visible).toHaveLength(14);
    const stops = visible.filter((cell) => cell.tabIndex === 0);
    expect(stops).toHaveLength(1);
    act(() => stops[0]!.focus());
    fireEvent.keyDown(stops[0]!, { key: 'Home' });
    expect(document.activeElement).toBe(month[16]);
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(month[17]);
    act(() => resize(680));
    expect(card.getAllByRole('button')).toHaveLength(30);
  });

  it('历史查询失败时，打卡表只列出今天的签到结果', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const rows = [record({ createdAt: new Date().toISOString() })];
    serve(rows);
    server.on({
      [LIST]: ({ query }: { query: URLSearchParams }) =>
        query.has('to') ? reply(500, { message: '历史记录暂时不可用' }) : listCheckins(rows, query),
    });
    renderPage(<CheckinPage />);
    await screen.findByRole('button', { name: '账号 1，今天，已签到' });
    const card = within(screen.getByRole('group', { name: '每个连接每天的签到结果' }));
    expect(card.getAllByRole('button')).toHaveLength(2);
    expect(card.getByRole('button', { name: '账号 2，今天，还没有签到' })).toBeTruthy();
  });

  it('今天查询失败时，保留可打开的历史签到，今天的总览和单元格都不报未签到', async () => {
    freezeCardDate();
    const history = [record({ createdAt: new Date(2026, 11, 23, 8).toISOString() })];
    serve([], { accounts: [member(1)] });
    server.on({
      [LIST]: ({ query }: { query: URLSearchParams }) =>
        query.has('from') && !query.has('to')
          ? reply(500, { message: '今日记录暂时不可用' })
          : listCheckins(query.has('to') ? history : [], query),
    });
    renderPage(<CheckinPage />);
    const yesterday = await screen.findByRole('button', { name: '账号 1，12/23，已签到' });
    const panel = within(screen.getByRole('region', { name: '签到总览' }));
    const today = panel.getByRole('button', { name: '账号 1，今天，无法读取签到状态' });
    expect(panel.getByText('状态未知')).toBeTruthy();
    act(() => today.focus());
    expect(panel.getByText('状态未知')).toBeTruthy();
    expect(panel.queryByText(/没有签到/)).toBeNull();
    act(() => yesterday.focus());
    expect(panel.getByText('已签到')).toBeTruthy();
    fireEvent.click(yesterday);
    expect(await screen.findByRole('dialog', { name: '账号 1' })).toBeTruthy();
  });

  it('点开一条看到完整说明和签到方式，并能重新签到', async () => {
    serve([record({ id: 1, status: 'failed', message: '签到失败：需要在站点网页登录一次', presetId: 'daily' })]);
    server.on({ 'POST /api/checkin/trigger/:id': { success: true } });
    renderPage(<CheckinPage />);
    const [row] = await screen.findAllByRole('listitem');
    fireEvent.click(within(row!).getByRole('button', { name: /账号 1/ }));
    const drawer = await screen.findByRole('dialog', { name: '账号 1' });
    expect(within(drawer).getByText('签到失败：需要在站点网页登录一次')).toBeTruthy();
    expect(await within(drawer).findByText('每日签到')).toBeTruthy();
    fireEvent.click(await within(drawer).findByRole('button', { name: '重新签到' }));
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/checkin/trigger/1']);
  });

  it('已解除账号关联的其他站点签到保留历史名称，不提供重试或连接跳转', async () => {
    serve([record({ accountId: null, accountName: '历史连接', status: 'failed', canRetry: false })]);
    renderPage(<CheckinPage />);
    const [row] = await screen.findAllByRole('listitem');
    fireEvent.click(within(row!).getByRole('button', { name: /历史连接/ }));
    const drawer = await screen.findByRole('dialog', { name: '历史连接' });
    expect(within(drawer).queryByRole('button', { name: '重新签到' })).toBeNull();
    expect(within(drawer).queryByRole('link', { name: '查看连接' })).toBeNull();
    expect(server.writes()).toEqual([]);
  });

  it('500 条已解除关联的记录只占历史分页，今日签到仍显示有效账号', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const createdAt = new Date().toISOString();
    const detached = Array.from({ length: 500 }, (_, index) =>
      record({ id: 501 - index, accountId: null, accountName: '已移除的旧记录', canRetry: false, createdAt }),
    );
    const rows = [...detached, record({ id: 1, createdAt })];
    serve([], { accounts: [1, 2, 3, 4].map(member) });
    server.on({ [LIST]: ({ query }: { query: URLSearchParams }) => listCheckins(rows, query) });
    renderPage(<CheckinPage />);
    expect(await screen.findByRole('button', { name: '账号 1，今天，已签到' })).toBeTruthy();
    expect(screen.getAllByText('已移除的旧记录').length).toBeGreaterThan(0);
    const queries = server.requests(LIST).map(({ query }) => query);
    const card = queries.filter((query) => query.has('from'));
    expect(card.map((query) => query.get('includeDetached'))).toEqual(['0', '0']);
    expect(card.find((query) => query.has('to'))?.get('to')).toBe(card.find((query) => !query.has('to'))?.get('from'));
    expect(queries.find((query) => !query.has('from'))?.get('includeDetached')).toBe('1');
  });

  it.each([[null, 'Connection removed'], ['连接已移除', '连接已移除']] as const)(
    '英文界面列表和详情只翻译无名占位文案，保留原名 %s', async (accountName, label) => {
      localStorage.setItem('app_language', 'en');
      serve([record({ accountId: null, accountName, canRetry: false })]);
      renderPage(<CheckinPage />);
      const [row] = await screen.findAllByRole('listitem');
      expect(within(row).getByText(label)).toBeTruthy();
      fireEvent.click(within(row).getByRole('button'));
      const drawer = await screen.findByRole('dialog');
      expect(await within(drawer).findByText('Raw record')).toBeTruthy();
      expect(screen.getByRole('dialog', { name: label })).toBeTruthy();
      expect(server.writes()).toEqual([]);
    },
  );

  it('没有能签到的连接时引导去添加', async () => {
    serve([], { accounts: [account({ id: 1 })] });
    renderPage(<CheckinPage />);
    expect((await screen.findByText('添加连接')).closest('a')?.getAttribute('href')).toBe('/sites?connect=any');
    expect(screen.queryByRole('button', { name: '全部签到' })).toBeNull();
  });
});
