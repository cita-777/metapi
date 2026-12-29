// @vitest-environment jsdom
import { act, fireEvent, renderHook, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { subscribeDomains } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { settings } from '@/demo/fixtures/settings';
import { listCheckins } from '@/demo/activity';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import { deferred } from '../../../test-utils/deferred';
import { subscribedId, taskFrame, taskReply, taskStream } from '../../../test-utils/taskEvents';
import { persistAuthSession } from '../../../authSession';
import type { CheckinItem } from '../../../domain/operationsContracts';
import CheckinPage from './CheckinPage';
import { punchCard } from './checkin/checkinPresentation';
import { runCheckin, useCheckin } from './checkin/useCheckin';
import { useCheckinLogs, useOperationsAction } from './operations/useOperations';

setupPageTests();

const LIST = 'GET /api/checkin/logs';
const TRIGGER = 'POST /api/trpc/checkin.trigger';
const WATCH = 'GET /api/trpc/tasks.watch';
const SETTINGS = 'GET /api/trpc/settings.read';

function receipt(ids: number[], exceptions: Record<number, { status: 'failed' | 'skipped'; message: string }> = {}) {
  const results = ids.map(accountId => ({ accountId, ...(exceptions[accountId] ?? { status: 'success', message: '签到成功' }) }));
  const count = (status: string) => results.filter(row => row.status === status).length;
  return {
    summary: { success: count('success'), failed: count('failed'), skipped: count('skipped'), total: results.length },
    results,
  };
}

function serveSingle(accountId: number) {
  server.on({
    [TRIGGER]: { taskId: 'sign', reused: false },
    [WATCH]: taskReply('sign', { type: 'checkin', result: receipt([accountId]) }),
  });
}

function record(value: Partial<CheckinItem> = {}): CheckinItem {
  const id = value.id ?? 1;
  return {
    id,
    accountId: id,
    accountName: `账号 ${id}`,
    siteId: 1,
    siteName: '甲站',
    identityRevision: 1,
    presetLabel: null,
    outcomeLabel: '签到成功',
    balanceReward: 0,
    status: 'success',
    message: '签到成功',
    reward: null,
    createdAt: '2026-01-02T03:04:05.000Z',
    presetId: null,
    rewardKind: null,
    verificationState: null,
    canRetry: value.status === 'failed' || value.status === 'skipped',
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

function serve(items: CheckinItem[], { accounts = [member(1), member(2)], runtime = {} } = {}) {
  server.on({
    [LIST]: ({ query }: { query: URLSearchParams }) => {
      const page = listCheckins(items, query);
      if (!page) return reply(400, { code: 'BAD_REQUEST', message: '签到查询参数无效' });
      return page;
    },
    'GET /api/accounts': { generatedAt: '2026-01-01T00:00:00Z', accounts },
    'GET /api/sites': [site({ id: 1, name: '甲站' })],
    [SETTINGS]: { ...settings, checkinEnabled: true, ...runtime },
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
      record({ id: 5_000, reward: '16', balanceReward: 16, rewardKind: 'balance', createdAt: '2026-01-30T12:00:00Z' }),
      record({ id: 1, reward: '4', balanceReward: 4, rewardKind: 'balance' }),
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
      record({ id: 1, reward: '1.5', balanceReward: 1.5, rewardKind: 'balance', verificationState: 'verified' }),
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
    );
    serveSingle(1);
    renderPage(<CheckinPage />);
    fireEvent.click(await screen.findByRole('button', { name: '重试' }));
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(server.writes()).toEqual([TRIGGER]);
    expect(server.requests(TRIGGER)[0]?.body).toEqual({ retryTargets: [{ logId: 11, accountId: 1, identityRevision: 1 }] });
  });

  it('重试失败项只签到失败的连接；仍然失败时说明原因', async () => {
    serve([record({ id: 1, status: 'failed' }), record({ id: 2, status: 'failed' })]);
    server.on({
      [TRIGGER]: { taskId: 'retry', reused: true },
      [WATCH]: taskReply('retry', { type: 'checkin', result: {
        summary: { success: 0, failed: 1, skipped: 1, total: 2 },
        results: [
          { accountId: 1, status: 'failed', message: '站点没有响应' },
          { accountId: 2, status: 'skipped', message: '需要人工验证' },
        ],
      } }),
    });
    renderPage(<CheckinPage />);
    fireEvent.click(await screen.findByRole('button', { name: '重试失败项（2）' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('站点没有响应');
    expect(alert.textContent).toContain('签到已完成，失败 1 个，跳过 1 个');
    expect(server.requests(TRIGGER)[0]!.body).toEqual({ retryTargets: [
      { logId: 1, accountId: 1, identityRevision: 1 }, { logId: 2, accountId: 2, identityRevision: 1 },
    ] });
    expect(server.writes()).toEqual([TRIGGER]);
  });

  it('翻页后旧失败行不代替最新记录，批量重试沿用其他页的原始代次', async () => {
    serve([
      record({ id: 61, accountId: 1, status: 'failed' }),
      record({ id: 59, accountId: 2, identityRevision: 4, status: 'failed' }),
      ...Array.from({ length: 23 }, (_, i) => record({ id: 58 - i, accountId: 3 })),
      record({ id: 11, accountId: 1, status: 'failed', message: '以前的失败' }),
    ]);
    server.on({
      [TRIGGER]: { taskId: 'mixed', reused: false },
      [WATCH]: taskReply('mixed', { type: 'checkin', result: receipt([1, 2], {
        2: { status: 'skipped', message: '这条记录已无法重试，请刷新核实' },
      }) }),
    });
    renderPage(<CheckinPage />, { path: '/checkin?size=25&page=2' });
    expect(await screen.findByText('以前的失败')).toBeTruthy();
    expect(screen.queryByRole('button', { name: '重试' })).toBeNull();
    fireEvent.click(await screen.findByRole('button', { name: '重试失败项（2）' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('签到已完成，跳过 1 个');
    expect(alert.textContent).toContain('这条记录已无法重试，请刷新核实');
    expect(server.requests(TRIGGER).map(request => request.body)).toEqual([{ retryTargets: [
      { logId: 61, accountId: 1, identityRevision: 1 }, { logId: 59, accountId: 2, identityRevision: 4 },
    ] }]);
  });

  it.each(['complete', 'missing', 'cancel'])('501 个连接逐批核实，尾批仍按自动签到选择处理（%s）', async mode => {
    const ids = Array.from({ length: 501 }, (_, i) => i + 1);
    const controller = new AbortController();
    server.on({ [TRIGGER]: { taskId: 'chunk', reused: false } });
    const wait = vi.fn(async () => {
      if (server.requests(TRIGGER).length === 2) return receipt([501]);
      if (mode === 'cancel') controller.abort();
      return receipt(ids.slice(0, mode === 'missing' ? 499 : 500));
    });
    const run = runCheckin([...ids, 1], { signal: controller.signal }, vi.fn(), wait, String);
    if (mode === 'complete') await expect(run).resolves.toMatchObject({ message: '签到已完成' });
    else if (mode === 'missing') await expect(run).rejects.toThrow('请刷新核实');
    else await expect(run).rejects.toMatchObject({ name: 'AbortError' });
    const expected = [{ accountIds: ids.slice(0, 500) }];
    if (mode === 'complete') expected.push({ accountIds: [501] });
    expect(server.requests(TRIGGER).map(request => request.body)).toEqual(expected);
    expect(wait).toHaveBeenCalledTimes(expected.length);
  });

  it('全部签到断流只重连原任务，重复终态不重发领取', async () => {
    serve([]);
    const frame = taskFrame('sign', { type: 'checkin', result: receipt([1]) });
    const attempts: unknown[] = [];
    server.on({
      [TRIGGER]: { taskId: 'sign', reused: true },
      [WATCH]: ({ query }: { query: URLSearchParams }) => {
        attempts.push(JSON.parse(query.get('input')!));
        return attempts.length === 1
          ? taskStream(taskFrame('sign', { revision: 2, type: 'checkin', status: 'running' }))
          : taskStream(frame, frame);
      },
    });
    renderPage(<CheckinPage />);
    const all = await screen.findByRole('button', { name: '全部签到' });
    fireEvent.click(all);
    fireEvent.click(all);
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(attempts).toEqual([
      { taskId: 'sign', sinceRevision: 0, sinceLogSeq: 0 },
      { taskId: 'sign', sinceRevision: 2, sinceLogSeq: 0 },
    ]);
    expect(server.requests(TRIGGER)[0]?.body).toEqual({});
    expect(server.writes()).toEqual([TRIGGER]);
  });

  it.each(['receipt', 'missing', 'short', 'duplicate', 'wrong'])('无法确认任务时刷新核实只回读相关数据（%s）', async failure => {
    const verifyNotice = vi.spyOn(toast, 'verify');
    const failed = vi.spyOn(toast, 'failed');
    const ids = failure === 'short' ? [1] : failure === 'duplicate' ? [1, 1] : [1, 3];
    serve([record({ status: 'failed' }), record({ id: 2, status: 'failed' })]);
    server.on({
      [TRIGGER]: failure === 'receipt' ? reply(500, { message: '站点没有响应' }) : { taskId: 'lost', reused: false },
      [WATCH]: failure === 'missing' ? taskStream('data: {"type":"not_found","taskId":"lost"}\n\n')
        : taskReply('lost', { type: 'checkin', result: receipt(ids) }),
    });
    renderPage(<CheckinPage />);
    fireEvent.click(await screen.findByRole('button', { name: '重试失败项（2）' }));
    const verify = await screen.findByRole('button', { name: '刷新核实' });
    expect(verifyNotice).toHaveBeenCalledOnce();
    expect(failed).not.toHaveBeenCalled();
    const reads = () => [LIST, 'GET /api/accounts', 'GET /api/sites'].map(route => server.requests(route).length);
    const before = reads();
    fireEvent.click(verify);
    await waitFor(() => expect(reads().every((count, i) => count > before[i])).toBe(true));
    expect(server.requests(SETTINGS)).toHaveLength(1);
    expect(server.writes()).toEqual([TRIGGER]);
    expect(server.requests(WATCH)).toHaveLength(failure === 'receipt' ? 0 : 1);
    expect(screen.queryByText('签到已完成')).toBeNull();
  });

  it.each([
    ['trigger', 'zh'], ['watch', 'zh'], ['short', 'en'], ['failed', 'zh'], ['refused', 'zh'], ['allSucceeded', 'zh'],
  ])('第二批中断保留首批失败和跳过的连接，不提交第三批（%s，%s）', async (failure, language) => {
    localStorage.setItem('app_language', language);
    const english = language === 'en';
    const ids = Array.from({ length: 1001 }, (_, i) => i + 1);
    // 和仪表盘一样按连接编号发起签到，保留记录查询以核对刷新范围。
    function Batch() {
      const { checkin, busy } = useCheckin([member(1), member(2)]);
      useCheckinLogs({});
      return <button disabled={busy} onClick={() => checkin(ids)}>立即签到</button>;
    }
    const first = taskReply('first', { type: 'checkin', result: receipt(ids.slice(0, 500), failure === 'allSucceeded' ? {} : {
      1: { status: 'failed', message: '签到失败' },
      2: { status: 'skipped', message: '连接已停用' },
    }) });
    const second = failure === 'watch' ? taskStream('data: {"type":"not_found","taskId":"second"}\n\n')
      : failure === 'failed' ? taskReply('second', { type: 'checkin', status: 'failed', error: '后台任务失败' })
      : taskReply('second', { type: 'checkin', result: receipt(ids.slice(500, 999), {
        501: { status: 'failed', message: '未核实的行' },
      }) });
    const next = failure === 'trigger' ? reply(500) : failure === 'refused' ? reply(409, { message: '连接已变更' })
      : { taskId: 'second', reused: false };
    serve([]);
    server.on({
      [TRIGGER]: () => server.requests(TRIGGER).length === 1 ? { taskId: 'first', reused: false } : next,
      [WATCH]: () => server.requests(WATCH).length === 1 ? first : second,
    });
    renderPage(<Batch />);
    fireEvent.click(await screen.findByRole('button', { name: english ? 'Check in now' : '立即签到' }));
    const reason = failure === 'failed' ? '后台任务失败' : failure === 'refused' ? '连接已变更' : null;
    const notice = within(reason
      ? await screen.findByRole('alert')
      : await screen.findByRole('dialog', { name: english ? /Task result unknown/ : /暂时无法确认任务结果/ }));
    expect(notice.getByText(english ? /Results confirmed for 500 of 1001 connections/ : /已确认 500\/1001 个连接的结果/)).toBeTruthy();
    if (failure !== 'allSucceeded') {
      const rows = notice.getAllByRole('listitem').map(row => row.textContent);
      expect(rows).toContainEqual(expect.stringMatching(english ? /账号 1.*Check-in failed/ : /账号 1.*签到失败/));
      expect(rows).toContainEqual(expect.stringMatching(english ? /账号 2.*Connection disabled/ : /账号 2.*连接已停用/));
    }
    expect(screen.queryByText('未核实的行')).toBeNull();
    expect(screen.queryByText(/签到已完成|Check-in completed/)).toBeNull();
    if (reason) {
      expect(notice.getByText(reason)).toBeTruthy();
      expect(screen.queryByRole('button', { name: '刷新核实' })).toBeNull();
    } else {
      const verify = await notice.findByRole('button', { name: english ? 'Refresh to check' : '刷新核实' });
      const before = server.requests(LIST).length;
      fireEvent.click(verify);
      await waitFor(() => expect(server.requests(LIST).length).toBeGreaterThan(before));
    }
    expect(server.requests(TRIGGER).map(request => request.body)).toEqual([
      { accountIds: ids.slice(0, 500) }, { accountIds: ids.slice(500, 1000) },
    ]);
    expect(server.requests(WATCH).map(subscribedId)).toEqual(next instanceof Response ? ['first'] : ['first', 'second']);
    expect(server.writes()).toEqual([TRIGGER, TRIGGER]);
  });

  it.each(['trigger', 'watch', 'session'])('离开页面或换会话后忽略迟到的签到回执（%s）', async mode => {
    const pending = deferred<Response>();
    server.on({ [TRIGGER]: mode === 'trigger' ? () => pending.promise : { taskId: 'late', reused: false }, [WATCH]: () => pending.promise });
    const close = vi.spyOn(toast, 'close');
    const verify = vi.spyOn(toast, 'verify');
    const failed = vi.spyOn(toast, 'failed');
    const successNotice = vi.spyOn(toast, 'success');
    const refresh = vi.fn();
    onTestFinished(subscribeDomains(['checkin'], refresh));
    const { result, unmount } = renderHook(() => useOperationsAction({ floating: true }));
    let running!: Promise<unknown>;
    await act(async () => {
      running = result.current.run((options, say, wait) => runCheckin([1], options, say, wait, String), ['checkin']);
    });
    expect(server.requests(WATCH)).toHaveLength(mode === 'trigger' ? 0 : 1);
    if (mode !== 'session') unmount();
    else persistAuthSession(undefined, 'another-session');
    await act(async () => {
      pending.resolve(mode === 'trigger' ? reply(500) : taskReply('late', { type: 'checkin', result: receipt([2]) }));
      await running;
    });
    expect(refresh).not.toHaveBeenCalled();
    expect(verify).not.toHaveBeenCalled();
    expect(failed).not.toHaveBeenCalled();
    expect(successNotice).not.toHaveBeenCalled();
    if (mode !== 'session') expect(close).toHaveBeenCalledOnce();
    expect(server.writes()).toEqual([TRIGGER]);
  });

  it('全部跳过时说明没有签到，不把任务结束显示为领取成功', async () => {
    serve([]);
    server.on({
      [TRIGGER]: { taskId: 'skips', reused: false },
      [WATCH]: taskReply('skips', { type: 'checkin', result: {
        summary: { total: 2, success: 0, failed: 0, skipped: 2 },
        results: [1, 2].map(accountId => ({ accountId, status: 'skipped', message: '站点已禁用' })),
      } }),
    });
    renderPage(<CheckinPage />);
    fireEvent.click(await screen.findByRole('button', { name: '全部签到' }));
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('没有签到');
    expect(alert.textContent).toContain('站点已禁用');
    expect(server.writes()).toEqual([TRIGGER]);
  });

  it('身份变更后旧记录仍用快照，不算作新身份今天的签到或提供操作', async () => {
    const current = { ...member(1), identityRevision: 2 };
    serve([record({ accountName: '原身份', createdAt: new Date().toISOString(), canRetry: false })], { accounts: [current] });
    renderPage(<CheckinPage />);
    expect(await screen.findByRole('button', { name: '账号 1，今天，还没有签到' })).toBeTruthy();
    const [row] = await screen.findAllByRole('listitem');
    fireEvent.click(within(row!).getByRole('button', { name: /原身份/ }));
    const drawer = await screen.findByRole('dialog', { name: '原身份' });
    expect(within(drawer).queryByRole('link', { name: '查看连接' })).toBeNull();
    expect(server.writes()).toEqual([]);
  });

  it('点打卡表只看这个连接，这时主按钮只签到它；再点一次恢复', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    const ids = [1, 2, 3, 4, 5, 6];
    serve(ids.map((id) => record({ id, createdAt: new Date().toISOString() })), { accounts: ids.map(member) });
    serveSingle(3);
    renderPage(<CheckinPage />);
    expect(await screen.findByRole('button', { name: '账号 3，今天，已签到' })).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /^账号 3/, pressed: false }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ accountId: '3' }));
    fireEvent.click(screen.getByRole('button', { name: '签到这个连接' }));
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(server.writes()).toEqual([TRIGGER]);
    expect(server.requests(TRIGGER)[0]?.body).toEqual({ accountId: 3 });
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
    serve([record({ id: 1, status: 'failed', message: '签到失败：需要在站点网页登录一次', presetId: 'daily', presetLabel: '每日签到' })]);
    serveSingle(1);
    renderPage(<CheckinPage />);
    const [row] = await screen.findAllByRole('listitem');
    fireEvent.click(within(row!).getByRole('button', { name: /账号 1/ }));
    const drawer = await screen.findByRole('dialog', { name: '账号 1' });
    expect(within(drawer).getByText('签到失败：需要在站点网页登录一次')).toBeTruthy();
    expect(await within(drawer).findByText('每日签到')).toBeTruthy();
    fireEvent.click(await within(drawer).findByRole('button', { name: '重新签到' }));
    expect(await screen.findByText('签到已完成')).toBeTruthy();
    expect(server.writes()).toEqual([TRIGGER]);
    expect(server.requests(TRIGGER)[0]?.body).toEqual({ retryTargets: [{ logId: 1, accountId: 1, identityRevision: 1 }] });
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
    expect(card.map((query) => query.get('includeDetached'))).toEqual(['false', 'false']);
    expect(card.find((query) => query.has('to'))?.get('to')).toBe(card.find((query) => !query.has('to'))?.get('from'));
    expect(queries.find((query) => !query.has('from'))?.get('includeDetached')).toBe('true');
    expect(queries.every(query => !query.has('view'))).toBe(true);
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
