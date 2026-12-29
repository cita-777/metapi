// @vitest-environment jsdom
import { rebuilt } from '@/testing/routeRpc';
import { listUsageLogs } from '@/demo/fixtures/usage';
import { subscribedId, taskReply, taskStream } from '../../../../test-utils/taskEvents';
import { act, fireEvent, renderHook, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { ApiError, type ApiRequestOptions } from '../../../../api';
import { persistAuthSession } from '../../../../authSession';
import { deferred } from '../../../../test-utils/deferred';
import { subscribeDomains, type DomainId } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { I18nProvider } from '@/i18n';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, accountHealth, site } from '@/testing/records';
import { commandResult, commandWarnings, failedItemsOf, runPicked, useResourceAction } from './resourceQueries';
import { SiteEditor } from './SiteEditor';
import { useConnectionActions } from './useConnectionActions';
import { useConnectionSwitches } from './useConnectionSwitches';

setupPageTests();

function setup(domain: DomainId = 'accounts') {
  const success = vi.spyOn(toast, 'success').mockImplementation(() => '');
  const invalidated = vi.fn();
  onTestFinished(subscribeDomains([domain], invalidated));
  const { result, unmount } = renderHook(() => useResourceAction(), { wrapper: I18nProvider });
  return { result, success, invalidated, end: unmount };
}

describe('保存和批量操作的结果', () => {
  const batch = {
    success: true, batch: true, message: '批量添加完成：成功 2，失败 0',
    items: [{ status: 'created', id: 1, jobId: 'a' }, { status: 'created', id: 2, jobId: 'b' }],
  };

  it('复用同一个排队任务的两个观察者，只因终态刷新一次', async () => {
    const pending = deferred<void>();
    server.on({ 'GET /api/trpc/tasks.watch': async () => {
      await pending.promise;
      return taskReply('shared', { result: { success: true } });
    } });
    const { result, invalidated, end } = setup();
    const second = setup();
    const queued = async () => ({ success: true, queued: true, jobId: 'shared' });
    let waiting!: Promise<unknown>;
    await act(async () => {
      waiting = Promise.all([result.current.run(queued, ['accounts']), second.result.current.run(queued, ['accounts'])]);
    });
    expect(invalidated).not.toHaveBeenCalled();
    await act(async () => { pending.resolve(); await waiting; });
    expect(invalidated).toHaveBeenCalledOnce();
    expect(second.invalidated).toHaveBeenCalledOnce();
    end();
    second.end();
  });

  it('批量初始化全部成功只提示一次，完成后重新读取连接', async () => {
    const info = vi.spyOn(toast, 'info').mockImplementation(() => '');
    server.on({ 'GET /api/trpc/tasks.watch': (request: { query: URLSearchParams }) => taskReply(subscribedId(request), { result: { refreshedBalance: true } }) });
    const { result, success, invalidated, end } = setup();
    await act(async () => { await result.current.run(async () => batch, ['accounts']); });
    expect(server.requests('GET /api/trpc/tasks.watch').map(subscribedId).sort()).toEqual(['a', 'b']);
    expect(invalidated).toHaveBeenCalledTimes(2);
    expect(success).toHaveBeenCalledExactlyOnceWith(batch.message, undefined);
    expect(info).not.toHaveBeenCalled();
    expect(result.current.error).toBe('');
    end();
  });

  it.each(['zh', 'en'])('批量回执保留两类总数，优先列三个余额失败名称，未排队项不轮询（%s）', async (language) => {
    localStorage.setItem('app_language', language);
    const info = vi.spyOn(toast, 'info').mockImplementation(() => '');
    server.on({
      'GET /api/trpc/tasks.watch': (request: { query: URLSearchParams }) => subscribedId(request) === 'missing'
        ? taskStream('data: {"type":"not_found","taskId":"missing"}\n\n')
        : taskReply(subscribedId(request), { result: { coverageRefresh: {
          balance: { success: false, error: '连接已保存，余额刷新失败（HTTP 429），请稍后再试' },
        } } }),
    });
    const items = [
      ...[1, 2, 3, 4].map((id) => ({ status: 'created', id, username: '示例'.repeat(50) + ' #' + id, jobId: String(id) })),
      { status: 'created', id: 5, jobId: 'missing' },
      { status: 'created', id: 6 },
      { status: 'failed', index: 6, message: '凭据未通过验证' },
    ];
    const { result, success, end } = setup();
    await act(async () => { await result.current.run(async () => ({ ...batch, items }), ['accounts']); });
    expect(result.current.error).toContain('Key #7: 凭据未通过验证');
    expect(server.requests('GET /api/trpc/tasks.watch')).toHaveLength(5);
    expect(info).toHaveBeenCalledOnce();
    const warning = info.mock.calls[0]![0];
    expect(warning).toMatch(language === 'zh'
      ? /4 个连接余额刷新失败：.*#1.*HTTP 429.*#2.*#3.*….*1 个连接的初始化需要检查…$/
      : /Balance refresh failed for 4 connections: .*#1.*HTTP 429.*#2.*#3.*….*Check setup for 1 connection…$/);
    expect(warning.match(/#\d+/g)).toEqual(['#1', '#2', '#3']);
    expect(warning).not.toContain('example-private-body');
    expect(warning.length).toBeLessThan(language === 'zh' ? 300 : 400);
    expect(success).not.toHaveBeenCalled();
    end();
  });

  it('批量等待时切换会话，不显示旧会话的结果也不刷新列表', async () => {
    const pending = deferred<unknown>();
    server.on({ 'GET /api/trpc/tasks.watch': () => pending.promise });
    const { result, success, invalidated, end } = setup();
    const info = vi.spyOn(toast, 'info').mockImplementation(() => '');
    let run!: Promise<unknown>;
    await act(async () => { run = result.current.run(async () => batch, ['accounts']); });
    expect(server.requests('GET /api/trpc/tasks.watch')).toHaveLength(2);
    expect(result.current.busy).toBe(true);
    expect(result.current.notice).toContain('可以先关闭');
    await act(async () => {
      persistAuthSession(undefined, 'another-session');
      pending.resolve(taskReply('a', { result: { refreshedBalance: true } }));
      expect(await run).toBeUndefined();
    });
    expect(invalidated).toHaveBeenCalledOnce();
    expect(result.current.busy).toBe(false);
    expect(result.current.notice).toBe('');
    expect(success).not.toHaveBeenCalled();
    expect(info).not.toHaveBeenCalled();
    end();
  });

  it('批量刷新额度只成功一部分时，列出每个失败的原因', () => {
    const result = commandResult({
      success: false,
      refreshed: 1,
      failed: 1,
      items: [
        { accountId: 1, success: true },
        { accountId: 2, success: false, error: '额度接口不可用' },
      ],
    });
    expect(commandWarnings(result)).toEqual(['#2: 额度接口不可用']);
  });

  it('服务器拒绝时显示原因；换了会话后，旧操作的结果不再提示也不刷新页面', async () => {
    const { result, success, invalidated, end } = setup();
    await act(async () => {
      await result.current.run(async () => ({ success: false, message: '上游拒绝' }), ['accounts']);
    });
    expect(result.current.error).toBe('上游拒绝');
    expect(invalidated).not.toHaveBeenCalled();

    let finish!: (value: { success: boolean }) => void;
    const pending = new Promise<{ success: boolean }>((resolve) => {
      finish = resolve;
    });
    let run!: Promise<unknown>;
    act(() => {
      run = result.current.run(() => pending, ['accounts']);
    });
    persistAuthSession(undefined, 'another-admin-token');
    await act(async () => {
      finish({ success: true });
      await run;
    });
    expect(invalidated).not.toHaveBeenCalled();
    expect(success).not.toHaveBeenCalled();
    end();
  });

  it.each([
    ['后台任务失败', { status: 'failed', error: '模型读取失败' }, '模型读取失败'],
    [
      '余额和模型刷新都失败',
      {
        status: 'succeeded',
        result: { coverageRefresh: {
          refresh: [{ accountId: 7, status: 'failed', errorMessage: '模型获取失败（请求超时）' }],
          balance: { success: false, error: '连接已保存，余额刷新失败（HTTP 503）' },
          rebuild: null,
        } },
      },
      '部分操作未完成：模型获取失败（请求超时）；连接已保存，余额刷新失败（HTTP 503）',
    ],
    [
      '后台任务完成但有几项失败',
      {
        status: 'succeeded',
        result: { success: false, imported: 1, items: [{ accountId: 2, success: false, error: '模型读取失败' }] },
      },
      '部分操作未完成：#2: 模型读取失败',
    ],
  ])('%s时写明原因，不提示成功', async (_name, task, message) => {
    server.on({ 'GET /api/trpc/tasks.watch': taskReply('task-7', task) });
    const { result, success, end } = setup();
    await act(async () => {
      await result.current.run(async () => ({ id: 7, queued: true, jobId: 'task-7' }), ['accounts']);
    });
    expect(result.current.error).toBe(message);
    expect(success).not.toHaveBeenCalled();
    end();
  });
});

describe('分批处理选中记录', () => {
  function selection(
    count: number,
    request: (ids: number[], options: ApiRequestOptions) => Promise<unknown>,
    atOnce?: number,
    domain: DomainId = 'accounts',
  ) {
    const { result, success, invalidated, end: close } = setup(domain);
    const picked = Array.from({ length: count }, (_, index) => ({ id: index + 1 }));
    const drop = vi.fn();
    const submit = () => runPicked(result.current, picked, {
      nameOf: ({ id }) => `连接 ${id}`,
      request,
      atOnce,
      domains: [domain],
      message: '操作已完成',
      drop,
    });
    return { picked, submit, drop, result, success, invalidated, close };
  }

  it.each([undefined, 501])('批量上限设为 %s 时，501 条先发 500 条，收到回执后再发最后一条，只刷新和提示一次', async (atOnce) => {
    const first = deferred<void>();
    const request = vi.fn(async (ids: number[]) => {
      if (ids[0] === 1) await first.promise;
      return { success: true, successIds: ids, failedItems: [] };
    });
    const { picked, submit, drop, invalidated, success } = selection(501, request, atOnce);
    const ids = picked.map(({ id }) => id);
    await act(async () => {
      const pending = submit();
      const sent = request.mock.calls.map(([part]) => part);
      first.resolve();
      expect(await pending).toEqual([]);
      expect(sent).toEqual([ids.slice(0, 500)]);
    });
    expect(request.mock.calls.map(([part]) => part)).toEqual([ids.slice(0, 500), [501]]);
    expect(drop).toHaveBeenCalledExactlyOnceWith(ids.map(String));
    expect(invalidated).toHaveBeenCalledOnce();
    expect(success).toHaveBeenCalledExactlyOnceWith('操作已完成', undefined);
  });

  it('漏报和明确失败的记录保留选中，成功与失败名单重叠时以失败为准', async () => {
    const { submit, picked, drop, result, success } = selection(4, async () => ({
      success: true, successIds: [1, 3, 4, 99], failedItems: [{ id: 3, message: '连接已被修改' }, { id: 4 }],
    }));
    await act(async () => { expect(await submit()).toEqual(picked.slice(1)); });
    expect(drop).toHaveBeenCalledExactlyOnceWith(['1']);
    expect(result.current.error).toBe('部分操作未完成：连接 2: 服务端未确认完成；连接 3: 连接已被修改；连接 4: 操作失败');
    expect(success).not.toHaveBeenCalled();
  });

  it.each(['抛出异常', '返回失败'])('中间一批%s时停止发送，只取消之前已确认成功的选择', async (failure) => {
    const request = vi.fn(async (ids: number[]) => {
      if (ids[0] === 1) return { success: true, successIds: [1, 5], failedItems: [{ id: 2, message: '连接已失效' }] };
      if (failure === '抛出异常') throw new Error('数据库正忙');
      return { success: false, message: '数据库正忙' };
    });
    const { submit, picked, drop, invalidated, result, success } = selection(5, request, 2);
    await act(async () => { expect(await submit()).toEqual(picked.slice(1)); });
    expect(request.mock.calls.map(([ids]) => ids)).toEqual([[1, 2], [3, 4]]);
    expect(drop).toHaveBeenCalledExactlyOnceWith(['1']);
    expect(result.current.error).toContain('连接 2: 连接已失效');
    expect(result.current.error).toContain('连接 3: 数据库正忙');
    expect(result.current.error).toContain('连接 5: 前一批操作中断，尚未提交');
    expect(invalidated).toHaveBeenCalledOnce();
    expect(success).not.toHaveBeenCalled();
  });

  it('一批缺少成功名单时保留整批，其他批仍按各自回执取消选择', async () => {
    const { submit, picked, drop, result, success } = selection(3, async (ids) => ids.includes(2)
      ? { success: true, failedItems: [{ id: 2, message: '连接已失效' }] }
      : { success: true, successIds: ids, failedItems: [] }, 2);
    await act(async () => { expect(await submit()).toEqual(picked.slice(0, 2)); });
    expect(drop).toHaveBeenCalledExactlyOnceWith(['3']);
    expect(result.current.error).toBe('部分操作未完成：连接 1: 服务端未确认完成；连接 2: 连接已失效');
    expect(success).not.toHaveBeenCalled();
  });

  it('只读取失败明细的调用方不需要提供成功名单，缺少原因仍计为失败', () => {
    expect(failedItemsOf({ success: true, failedItems: [{ id: 2 }] })).toEqual([{ id: 2, message: '操作失败' }]);
  });

  it('首批密钥回执到达后关闭面板，不发下一批，只刷新一次列表', async () => {
    const first = deferred<unknown>();
    const request = vi.fn(() => first.promise);
    const { picked, submit, drop, close, invalidated, success } = selection(501, request, 500, 'downstreamKeys');
    await act(async () => {
      const pending = submit();
      first.resolve({ success: true, successIds: picked.slice(0, 500).map(({ id }) => id) });
      close();
      expect(await pending).toBeUndefined();
    });
    expect(request).toHaveBeenCalledOnce();
    expect(invalidated).toHaveBeenCalledOnce();
    expect(drop).not.toHaveBeenCalled();
    expect(success).not.toHaveBeenCalled();
  });

  it.each([
    { when: '首批成功', refreshes: 1 },
    { when: '首批没有成功回执', unconfirmed: true, refreshes: 0 },
    { when: '已切换会话', switchSession: true, refreshes: 0 },
    { when: '错误也标记了已提交', error: new ApiError(409, '已提交', { committed: true }), refreshes: 1 },
  ])('取消第二批密钥请求时，$when，刷新列表 $refreshes 次', async ({ unconfirmed, switchSession, error, refreshes }) => {
    const started = deferred<AbortSignal>();
    const second = deferred<unknown>();
    const request = vi.fn(async (ids: number[], { signal }: ApiRequestOptions) => {
      if (ids[0] === 1) return { success: true, successIds: unconfirmed ? [] : ids };
      started.resolve(signal!);
      return second.promise;
    });
    const { submit, drop, close, invalidated, success } = selection(501, request, 500, 'downstreamKeys');
    await act(async () => {
      const pending = submit();
      const signal = await started.promise;
      if (switchSession) persistAuthSession(undefined, 'another-session');
      else close();
      expect(signal.aborted).toBe(true);
      second.reject(error ?? signal.reason);
      expect(await pending).toBeUndefined();
    });
    expect(request.mock.calls.map(([ids]) => ids.length)).toEqual([500, 1]);
    expect(invalidated).toHaveBeenCalledTimes(refreshes);
    expect(drop).not.toHaveBeenCalled();
    expect(success).not.toHaveBeenCalled();
  });

  it('等第一批时切换会话，即使收到成功回执也不再发送、取消选择或提示', async () => {
    const first = deferred<unknown>();
    const request = vi.fn(() => first.promise);
    const { submit, drop, result, invalidated, success } = selection(2, request, 1);
    await act(async () => {
      const pending = submit();
      expect(request).toHaveBeenCalledOnce();
      persistAuthSession(undefined, 'another-session');
      first.resolve({ success: true, successIds: [1] });
      expect(await pending).toBeUndefined();
    });
    expect(request).toHaveBeenCalledOnce();
    expect(drop).not.toHaveBeenCalled();
    expect(invalidated).not.toHaveBeenCalled();
    expect(success).not.toHaveBeenCalled();
    expect(result.current.error).toBe('');
  });
});

describe('连接检测回执', () => {
  const connections = ['主力', '备用'].map((displayName, index) => account({
    id: index + 1,
    displayName,
    credentialMode: 'session',
    capabilities: { canCheckin: false, canRefreshBalance: true, proxyOnly: false },
  }));
  const unhealthy = { accountId: 1, status: 'failed', state: 'unhealthy', message: '站点健康检查超时' };

  function Check({ quota = false, batch = false }) {
    const power = useConnectionSwitches(connections, { view: '' });
    const { check } = useConnectionActions({ power, quota, onEdit: vi.fn(), onModels: vi.fn() });
    return <button onClick={() => void check(batch ? connections : connections.slice(0, 1))}>开始检测</button>;
  }

  it.each([
    { quota: false, reason: unhealthy.message },
    { quota: true, reason: '授权已过期' },
  ])('单条检测已完成但失败时仍刷新连接，并直接显示原因“$reason”', async ({ quota, reason }) => {
    server.on({
      'POST /api/trpc/accounts.refreshHealth': accountHealth(unhealthy),
      'POST /api/trpc/oauth.refreshQuota': {
        success: false, refreshed: 0, failed: 1, items: [{ accountId: 1, success: false, error: reason }],
      },
    });
    const invalidated = vi.fn();
    onTestFinished(subscribeDomains(['accounts'], invalidated));
    renderPage(<Check quota={quota} />);
    fireEvent.click(screen.getByRole('button', { name: '开始检测' }));
    expect((await screen.findByRole('alert')).textContent).toBe(reason);
    expect(invalidated).toHaveBeenCalledOnce();
    expect(screen.queryByText(/状态检测已完成|额度已刷新/)).toBeNull();
  });

  it('批量检测保留每个异常连接的名字和原因，包括需要重试的连接', async () => {
    const changed = {
      accountId: 2, status: 'skipped', reason: 'identity_changed', message: '连接或站点设置已变更，请重新刷新',
    };
    server.on({
      'POST /api/trpc/accounts.refreshHealth': ({ body }: { body: { accountId: number } }) => accountHealth(body.accountId === 1 ? unhealthy : changed),
    });
    renderPage(<Check batch />);
    fireEvent.click(screen.getByRole('button', { name: '开始检测' }));
    expect((await screen.findByRole('alert')).textContent).toBe(`部分操作未完成主力${unhealthy.message}备用${changed.message}`);
    expect(screen.queryByText(/状态检测已完成/)).toBeNull();
  });
});

describe('添加站点', () => {
  const fillUrl = () =>
    fireEvent.change(screen.getByLabelText(/^站点地址/), { target: { value: 'relay.example.test' } });
  const submit = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

  it('站点已保存、禁用模型没保存时，再次保存只补上禁用模型', async () => {
    let attempts = 0;
    server.on({
      'POST /api/sites': reply(201, { id: 12, checkinPreset: 'auto', initializationPresetId: null }),
      'POST /api/trpc/sites.replaceDisabledModels': () => {
        attempts += 1;
        return attempts === 1 ? reply(500, { message: '禁用模型没有保存' }) : { siteId: 12, models: ['model-a'] };
      },
    });
    const closed = vi.fn();
    const created = vi.fn();
    renderPage(<SiteEditor onClose={closed} onCreated={created} />);
    fillUrl();
    fireEvent.click(screen.getByRole('button', { name: '高级设置' }));
    fireEvent.click(await screen.findByRole('button', { name: '禁用模型' }));
    const models = await screen.findByRole('textbox', { name: '不参与路由的模型' });
    fireEvent.change(models, { target: { value: 'model-a' } });
    fireEvent.keyDown(models, { key: 'Enter' });
    submit('添加站点');
    expect((await screen.findByRole('alert')).textContent).toBe('禁用模型没有保存');
    expect(closed).not.toHaveBeenCalled();
    submit('保存更改');
    await waitFor(() => expect(created).toHaveBeenCalledWith({ id: 12, name: 'relay.example.test' }));
    expect(server.writes()).toEqual([
      'POST /api/sites',
      'POST /api/trpc/sites.replaceDisabledModels',
      'POST /api/trpc/sites.replaceDisabledModels',
    ]);
    expect(server.requests('POST /api/trpc/sites.replaceDisabledModels')[1]?.body).toEqual({ siteId: 12, scope: 'ordinary', models: ['model-a'] });
  });

  it('识别不出平台时说明原因，把平台类型放到地址下面，选好后可以继续', async () => {
    server.on({
      'POST /api/sites': ({ body }: { body: { platform: string } }) =>
        body.platform
          ? reply(201, { id: 12, checkinPreset: 'auto', initializationPresetId: null })
          : reply(400, { message: 'Could not detect platform', code: 'PLATFORM_UNDETECTED' }),
    });
    const created = vi.fn();
    renderPage(<SiteEditor onClose={vi.fn()} onCreated={created} />);
    expect(screen.queryByRole('combobox', { name: '平台类型' })).toBeNull();
    fillUrl();
    submit('添加站点');
    expect((await screen.findByRole('alert')).textContent).toContain('没有识别出平台类型');
    // 平台较多，是可以搜索的选择框。
    const platform = screen.getByRole('combobox', { name: '平台类型' });
    fireEvent.keyDown(platform, { key: 'ArrowDown' });
    fireEvent.change(platform, { target: { value: 'new-api' } });
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    fireEvent.keyDown(platform, { key: 'Enter' });
    submit('添加站点');
    await waitFor(() => expect(created).toHaveBeenCalledWith({ id: 12, name: 'relay.example.test' }));
    expect(server.requests('POST /api/sites')[1]?.body).toMatchObject({
      url: 'https://relay.example.test',
      platform: 'new-api',
    });
  });

  it('打开抽屉时焦点在站点地址；地址格式不对本地拦截，改动后清除错误', async () => {
    renderPage(<SiteEditor onClose={vi.fn()} />);
    const input = screen.getByLabelText<HTMLInputElement>('站点地址');
    expect(document.activeElement).toBe(input);
    fireEvent.change(input, { target: { value: '随便写的' } });
    submit('添加站点');
    expect((await screen.findByRole('alert')).textContent).toBe('地址不正确');
    expect(server.writes()).toEqual([]);
    expect(screen.queryByRole('combobox', { name: '平台类型' })).toBeNull();
    fireEvent.change(input, { target: { value: 'relay.example.test' } });
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('添加站点后直接打开连接抽屉时不弹“站点已添加”提示，重复站点直接进入添加连接', async () => {
    const success = vi.spyOn(toast, 'success').mockImplementation(() => '');
    server.on({
      'POST /api/sites': reply(409, { message: 'already exists', code: 'DUPLICATE_SITE', existingSiteId: 5 }),
    });
    const closed = vi.fn();
    const created = vi.fn();
    renderPage(<SiteEditor onClose={closed} onCreated={created} />);
    fillUrl();
    submit('添加站点');
    await waitFor(() => expect(created).toHaveBeenCalledWith({ id: 5, name: 'relay.example.test' }));
    expect(closed).toHaveBeenCalledOnce();
    expect(success).not.toHaveBeenCalled();
  });
});

describe('编辑站点', () => {
  beforeEach(() => {
    server.on({ 'POST /api/trpc/usage.page': listUsageLogs([], {}), 'GET /api/trpc/sites.disabledModels': { siteId: 3, models: [] } });
  });

  it('回显原始内容保留设置，仅在保存时写入', async () => {
    server.on({ 'PATCH /api/sites/:id': { status: 'active', id: 3 } });
    const closed = vi.fn();
    renderPage(<SiteEditor value={site({ id: 3, preserveOriginalContent: true })} onClose={closed} />);
    fireEvent.click(screen.getByRole('button', { name: '代理和请求头' }));
    const toggle = screen.getByRole('switch', { name: /同协议时保留原始内容/ });
    expect(screen.getByText(/请求和响应.*上游模型名.*不补.*结束标记/)).toBeTruthy();
    expect(toggle.getAttribute('aria-checked')).toBe('true');
    fireEvent.click(toggle);
    expect(server.writes()).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
    await waitFor(() => expect(closed).toHaveBeenCalledOnce());
    expect(server.requests('PATCH /api/sites/:id')[0]?.body).toMatchObject({ preserveOriginalContent: false });
  });

  it('改了禁用模型才重新生成路由；生成失败时留在编辑页，再次保存会重试', async () => {
    let rebuilds = 0;
    server.on({
      'GET /api/trpc/sites.disabledModels': { siteId: 3, models: ['model-old'] },
      'GET /api/trpc/sites.availableModels': { siteId: 3, models: ['model-old'] },
      'PATCH /api/sites/:id': { status: 'active', id: 3 },
      'POST /api/trpc/sites.replaceDisabledModels': { siteId: 3, models: [] },
      'POST /api/trpc/routes.rebuild': () => {
        rebuilds += 1;
        return rebuilds === 1 ? reply(500, { message: '数据库忙' }) : rebuilt;
      },
    });
    const closed = vi.fn();
    const save = () => fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
    const { unmount } = renderPage(<SiteEditor value={site({ id: 3 })} onClose={closed} />);
    expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
    fireEvent.change(screen.getByLabelText('站点名称'), { target: { value: '更名' } });
    save();
    await waitFor(() => expect(closed).toHaveBeenCalledTimes(1));
    expect(server.writes()).toEqual(['PATCH /api/sites/3']);
    unmount();

    renderPage(<SiteEditor value={site({ id: 3 })} onClose={closed} />);
    fireEvent.click(await screen.findByRole('button', { name: '禁用模型' }));
    fireEvent.click(await screen.findByRole('button', { name: '移除 model-old' }));
    save();
    expect((await screen.findByRole('alert')).textContent).toBe('禁用的模型已保存，但路由没有重新生成：数据库忙');
    expect(closed).toHaveBeenCalledTimes(1);
    save();
    await waitFor(() => expect(closed).toHaveBeenCalledTimes(2));
    expect(rebuilds).toBe(2);
  });
});
