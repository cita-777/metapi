// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { chooseFromMenu, confirmWith, renderPage, reply, server, setupPageTests } from '@/testing/page';
import MonitorsPage from './MonitorsPage';

setupPageTests();

const CONFIG = 'GET /api/monitor/config';
const SAVE = 'PUT /api/monitor/config';
const SESSION = 'POST /api/monitor/session';
let saved: { ldohCookieConfigured: boolean; ldohCookieMasked: string };

const session = (minutes = 60) => ({
  success: true,
  expiresAt: new Date(Date.now() + minutes * 60_000).toISOString(),
});

beforeEach(() => {
  saved = { ldohCookieConfigured: true, ldohCookieMasked: 'abcdef****wxyz' };
  server.on({
    [CONFIG]: () => saved,
    [SAVE]: ({ body }: { body: { ldohCookie: string | null } }) => {
      saved = body.ldohCookie
        ? { ldohCookieConfigured: true, ldohCookieMasked: 'newnew****wxyz' }
        : { ldohCookieConfigured: false, ldohCookieMasked: '' };
      return { success: true, message: body.ldohCookie ? 'LDOH Cookie 已保存' : 'LDOH Cookie 已清空', ...saved };
    },
    [SESSION]: () => session(),
  });
});

describe('还没有登录 LDOH', () => {
  beforeEach(() => {
    saved = { ldohCookieConfigured: false, ldohCookieMasked: '' };
  });

  it('给出登录地址，也能不登录直接打开两个监控网站', async () => {
    renderPage(<MonitorsPage />);
    const login = await screen.findByRole('link', { name: '登录 LDOH' });
    expect(login.getAttribute('target')).toBe('_blank');
    for (const name of ['LDOH', 'check.linux.do'])
      expect(screen.getByText(name).closest('a')?.target).toBe('_blank');
    expect(server.requests(SESSION)).toEqual([]);
  });

  it('保存 Cookie 后直接打开监控', async () => {
    renderPage(<MonitorsPage />);
    const input = await screen.findByLabelText('LDOH 的 ld_auth_session');
    fireEvent.change(input, { target: { value: ' demo-cookie ' } });
    fireEvent.click(screen.getByRole('button', { name: '保存' }));
    expect(await screen.findByTitle('LDOH 可用性监控')).toBeTruthy();
    expect(server.requests(SAVE)[0]!.body).toEqual({ ldohCookie: 'demo-cookie' });
  });

  it('保存失败时说明原因，内容还在；改动后收起原因', async () => {
    server.on({ [SAVE]: reply(400, { message: 'Cookie 格式不对' }) });
    renderPage(<MonitorsPage />);
    const input = await screen.findByLabelText('LDOH 的 ld_auth_session');
    fireEvent.change(input, { target: { value: 'demo' } });
    fireEvent.click(screen.getByRole('button', { name: '保存' }));
    expect((await screen.findByRole('alert')).textContent).toContain('Cookie 格式不对');
    expect(input).toHaveProperty('value', 'demo');
    fireEvent.change(input, { target: { value: 'demo-2' } });
    expect(screen.queryByRole('alert')).toBeNull();
  });
});

describe('已经登录 LDOH', () => {
  it('更新 Cookie 时能看到现在用的是哪一个，取消就回到监控', async () => {
    renderPage(<MonitorsPage />);
    await screen.findByTitle('LDOH 可用性监控');
    await chooseFromMenu('LDOH', '更新 Cookie');
    const input = await screen.findByLabelText('LDOH 的 ld_auth_session');
    expect(input.getAttribute('placeholder')).toBe('abcdef****wxyz');
    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    expect(await screen.findByTitle('LDOH 可用性监控')).toBeTruthy();
    expect(server.requests(SAVE)).toEqual([]);
  });

  it('可以用保存的登录在新窗口打开', async () => {
    const opened = vi.spyOn(window, 'open').mockReturnValue(null);
    renderPage(<MonitorsPage />);
    await screen.findByTitle('LDOH 可用性监控');
    await chooseFromMenu('LDOH', '用保存的登录打开');
    expect(opened).toHaveBeenCalledWith('/monitor-proxy/ldoh/', '_blank', 'noopener');
  });

  it('清除登录要确认，之后回到填写 Cookie', async () => {
    renderPage(<MonitorsPage />);
    await screen.findByTitle('LDOH 可用性监控');
    await chooseFromMenu('LDOH', '清除登录');
    expect(server.requests(SAVE)).toEqual([]);
    await confirmWith('确认清除');
    expect(await screen.findByLabelText('LDOH 的 ld_auth_session')).toBeTruthy();
    expect(server.requests(SAVE)[0]!.body).toEqual({ ldohCookie: null });
  });

  it('打不开时说明原因，重新打开会再换一次会话', async () => {
    server.on({ [SESSION]: reply(500, { message: '监控会话创建失败' }) });
    renderPage(<MonitorsPage />);
    const alert = await screen.findByRole('alert');
    expect(alert.textContent).toContain('监控会话创建失败');
    server.on({ [SESSION]: () => session() });
    fireEvent.click(within(alert).getByRole('button', { name: '重新打开' }));
    expect(await screen.findByTitle('LDOH 可用性监控')).toBeTruthy();
    expect(server.requests(SESSION)).toHaveLength(2);
  });

  it('会话过期后不再显示旧页面', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    server.on({ [SESSION]: () => session(1) });
    renderPage(<MonitorsPage />);
    await screen.findByTitle('LDOH 可用性监控');
    await act(async () => {
      await vi.advanceTimersByTimeAsync(61_000);
    });
    expect(screen.getByRole('alert').textContent).toContain('页面已过期');
    expect(screen.queryByTitle('LDOH 可用性监控')).toBeNull();
  });
});

it('读不到配置时说明原因，可以重试', async () => {
  server.on({ [CONFIG]: reply(500, { message: '读取失败' }) });
  renderPage(<MonitorsPage />);
  const alert = await screen.findByRole('alert');
  server.on({ [CONFIG]: () => saved });
  fireEvent.click(within(alert).getByRole('button', { name: '重试' }));
  await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
  expect(await screen.findByTitle('LDOH 可用性监控')).toBeTruthy();
});
