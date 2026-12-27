// @vitest-environment jsdom
import { act, fireEvent, renderHook, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import { persistAuthSession } from '../../../../authSession';
import { deferred } from '../../../../test-utils/deferred';
import { subscribeDomains } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { I18nProvider } from '@/i18n';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { account, site } from '@/testing/records';
import { commandResult, commandWarnings, useResourceAction } from './resourceQueries';
import { SiteEditor } from './SiteEditor';
import { useConnectionActions } from './useConnectionActions';
import { useConnectionSwitches } from './useConnectionSwitches';

setupPageTests();

function setup() {
  const success = vi.spyOn(toast, 'success').mockImplementation(() => '');
  const invalidated = vi.fn();
  const unsubscribe = subscribeDomains(['accounts'], invalidated);
  const { result, unmount } = renderHook(() => useResourceAction(), { wrapper: I18nProvider });
  return {
    result,
    success,
    invalidated,
    end: () => {
      unsubscribe();
      unmount();
    },
  };
}

describe('保存和批量操作的结果', () => {
  const batch = {
    success: true, batch: true, message: '批量添加完成：成功 2，失败 0',
    items: [{ status: 'created', id: 1, jobId: 'a' }, { status: 'created', id: 2, jobId: 'b' }],
  };

  it('批量初始化全部成功只提示一次，完成后重新读取连接', async () => {
    const info = vi.spyOn(toast, 'info').mockImplementation(() => '');
    server.on({ 'GET /api/tasks/:id': { task: { status: 'succeeded', result: { refreshedBalance: true } } } });
    const { result, success, invalidated, end } = setup();
    await act(async () => { await result.current.run(async () => batch, ['accounts']); });
    expect(server.requests('GET /api/tasks/:id').map(({ params }) => params.id).sort()).toEqual(['a', 'b']);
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
      'GET /api/tasks/:id': ({ params }: { params: { id: string } }) => params.id === 'missing'
        ? reply(404, { message: 'example-private-body' })
        : { task: { status: 'succeeded', result: { coverageRefresh: {
          balance: { success: false, error: '连接已保存，余额刷新失败（HTTP 429），请稍后再试' },
        } } } },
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
    expect(server.requests('GET /api/tasks/:id')).toHaveLength(5);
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
    server.on({ 'GET /api/tasks/:id': () => pending.promise });
    const { result, success, invalidated, end } = setup();
    const info = vi.spyOn(toast, 'info').mockImplementation(() => '');
    let run!: Promise<unknown>;
    await act(async () => { run = result.current.run(async () => batch, ['accounts']); });
    expect(server.requests('GET /api/tasks/:id')).toHaveLength(2);
    expect(result.current.busy).toBe(true);
    expect(result.current.notice).toContain('可以先关闭');
    await act(async () => {
      persistAuthSession(undefined, 'another-session');
      pending.resolve({ task: { status: 'succeeded', result: { refreshedBalance: true } } });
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
    server.on({ 'GET /api/tasks/:id': { success: true, task } });
    const { result, success, end } = setup();
    await act(async () => {
      await result.current.run(async () => ({ id: 7, queued: true, jobId: 'task-7' }), ['accounts']);
    });
    expect(result.current.error).toBe(message);
    expect(success).not.toHaveBeenCalled();
    end();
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
      'POST /api/accounts/health/refresh': { success: true, results: [unhealthy] },
      'POST /api/oauth/connections/quota/refresh-batch': {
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
      'POST /api/accounts/health/refresh': ({ body }: { body: { accountId: number } }) => ({
        success: true, results: [body.accountId === 1 ? unhealthy : changed],
      }),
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
      'POST /api/sites': { success: true, id: 12 },
      'PUT /api/sites/:id/disabled-models': () => {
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
      'PUT /api/sites/12/disabled-models',
      'PUT /api/sites/12/disabled-models',
    ]);
    expect(server.requests('PUT /api/sites/:id/disabled-models')[1]?.body).toEqual({ models: ['model-a'] });
  });

  it('识别不出平台时说明原因，把平台类型放到地址下面，选好后可以继续', async () => {
    server.on({
      'POST /api/sites': ({ body }: { body: { platform: string } }) =>
        body.platform
          ? { success: true, id: 12 }
          : reply(400, { error: 'Could not detect platform', reason: 'undetected' }),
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
      'POST /api/sites': reply(409, { error: 'already exists', reason: 'duplicate', existingSiteId: 5 }),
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
    server.on({ 'GET /api/stats/proxy-logs': { items: [] }, 'GET /api/sites/:id/disabled-models': { models: [] } });
  });

  it('回显原始内容保留设置，仅在保存时写入', async () => {
    server.on({ 'PUT /api/sites/:id': { success: true, id: 3 } });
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
    expect(server.requests('PUT /api/sites/:id')[0]?.body).toMatchObject({ preserveOriginalContent: false });
  });

  it('改了禁用模型才重新生成路由；生成失败时留在编辑页，再次保存会重试', async () => {
    let rebuilds = 0;
    server.on({
      'GET /api/sites/:id/disabled-models': { siteId: 3, models: ['model-old'] },
      'GET /api/sites/:id/available-models': { siteId: 3, models: ['model-old'] },
      'PUT /api/sites/:id': { success: true, id: 3 },
      'PUT /api/sites/:id/disabled-models': { siteId: 3, models: [] },
      'POST /api/routes/rebuild': () => {
        rebuilds += 1;
        return rebuilds === 1 ? reply(500, { message: '数据库忙' }) : { success: true };
      },
    });
    const closed = vi.fn();
    const save = () => fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
    const { unmount } = renderPage(<SiteEditor value={site({ id: 3 })} onClose={closed} />);
    expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
    fireEvent.change(screen.getByLabelText('站点名称'), { target: { value: '更名' } });
    save();
    await waitFor(() => expect(closed).toHaveBeenCalledTimes(1));
    expect(server.writes()).toEqual(['PUT /api/sites/3']);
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
