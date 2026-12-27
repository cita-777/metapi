// @vitest-environment jsdom
import { act, fireEvent, renderHook, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { persistAuthSession } from '../../../../authSession';
import { subscribeDomains } from '@/app/domainResources';
import { toast } from '@/components/ui/toast';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { site } from '@/testing/records';
import { commandResult, commandWarnings, useResourceAction } from './resourceQueries';
import { SiteEditor } from './SiteEditor';

setupPageTests();

function setup() {
  const success = vi.spyOn(toast, 'success').mockImplementation(() => '');
  const invalidated = vi.fn();
  const unsubscribe = subscribeDomains(['accounts'], invalidated);
  const { result, unmount } = renderHook(() => useResourceAction());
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
