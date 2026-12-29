// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { chooseFromMenu, confirmWith, readReceipt, renderPage, reply, server, setupPageTests } from '@/testing/page';
import type { EventItem } from '../../../domain/operationsContracts';
import EventsPage from './EventsPage';

setupPageTests();

const LIST = 'POST /api/trpc/messages.events';

function event(value: Partial<EventItem> = {}): EventItem {
  const id = value.id ?? 1;
  return {
    id,
    type: 'status',
    relatedId: null,
    relatedType: null,
    title: `事件 ${id}`,
    message: `说明 ${id}`,
    level: 'info',
    read: true,
    createdAt: '2026-01-02T03:04:05.000Z',
    ...value,
  };
}

function serve(items: EventItem[], globalUnread = items.filter((item) => !item.read).length) {
  server.on({ [LIST]: { items, total: items.length, globalUnread, limit: 50, offset: 0 } });
}

const lastQuery = () => Object.fromEntries(server.requests(LIST).at(-1)!.query);
const many = Array.from({ length: 6 }, (_, index) => event({ id: index + 1, read: index > 1 }));

describe('程序日志', () => {
  it('点开没读过的一条：显示全文、类型和去处，并标为已读', async () => {
    serve([event({ id: 7, read: false, type: 'balance', relatedType: 'account', relatedId: 4, message: '第一行\n第二行' })]);
    server.on({ 'POST /api/trpc/messages.read': readReceipt });
    renderPage(<EventsPage />);
    const row = await screen.findByRole('button', { name: /事件 7/ });
    fireEvent.click(row);
    expect(row.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('余额')).toBeTruthy();
    expect(screen.getByText('查看连接').closest('a')?.getAttribute('href')).toContain('4');
    await waitFor(() => expect(server.requests('POST /api/trpc/messages.read')).toHaveLength(1));
    expect(server.requests('POST /api/trpc/messages.read')[0]!.body).toEqual({ kind: 'events', ids: [7] });
  });

  it('标为已读失败时不打断阅读，全文照常显示', async () => {
    serve([event({ id: 7, read: false })]);
    server.on({ 'POST /api/trpc/messages.read': reply(500, { message: '写入失败' }) });
    renderPage(<EventsPage />);
    const row = await screen.findByRole('button', { name: /事件 7/ });
    fireEvent.click(row);
    await waitFor(() => expect(server.requests('POST /api/trpc/messages.read')).toHaveLength(1));
    expect(screen.getByText('说明 7')).toBeTruthy();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('错误和警告除了灯的颜色，也写进名称里', async () => {
    serve([event({ id: 1, level: 'error' }), event({ id: 2, level: 'warning', read: false }), event({ id: 3, level: 'info' })]);
    renderPage(<EventsPage />);
    expect((await screen.findByRole('button', { name: /事件 1/ })).textContent).toContain('，错误');
    expect(screen.getByRole('button', { name: /事件 2/ }).textContent).toContain('，警告，未读');
    expect(screen.getByRole('button', { name: /事件 3/ }).textContent).not.toMatch(/，(错误|警告)/);
  });

  it('已读过的一条点开时不再发请求', async () => {
    serve([event({ id: 7 })]);
    renderPage(<EventsPage />);
    fireEvent.click(await screen.findByRole('button', { name: /事件 7/ }));
    expect(server.writes()).toEqual([]);
  });

  it('阅读状态、级别和类型可以一起筛选', async () => {
    serve(many);
    renderPage(<EventsPage />);
    fireEvent.click(await screen.findByRole('button', { name: '已读' }));
    fireEvent.click(screen.getByRole('button', { name: '筛选' }));
    fireEvent.click(within(await screen.findByRole('group', { name: '级别' })).getByRole('button', { name: '警告' }));
    fireEvent.click(within(screen.getByRole('group', { name: '类型' })).getByRole('button', { name: '令牌' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ read: 'true', level: 'warning', type: 'token' }));
  });

  it('可以只把当前页标为已读；当前页就是全部未读时不多给这一项', async () => {
    serve(many, 9);
    server.on({ 'POST /api/trpc/messages.read': readReceipt });
    renderPage(<EventsPage />);
    await screen.findByRole('button', { name: /事件 1/ });
    await chooseFromMenu('程序日志', '当前页标为已读');
    expect(await screen.findByText('当前页已标为已读')).toBeTruthy();
    expect(server.requests('POST /api/trpc/messages.read')[0]!.body).toEqual({ kind: 'events', ids: [1, 2] });
  });

  it('本页已读有缺失时提示部分失败，并重读实际未读数', async () => {
    serve(many, 9);
    server.on({ 'POST /api/trpc/messages.read': {
      items: [{ id: 1, status: 'marked' }, { id: 2, status: 'missing' }], affected: 1, globalUnread: 7,
    } });
    renderPage(<EventsPage />);
    await screen.findByRole('button', { name: /事件 1/ });
    await chooseFromMenu('程序日志', '当前页标为已读');
    expect(await screen.findByText(/部分操作失败/)).toBeTruthy();
    expect(screen.queryByText('当前页已标为已读')).toBeNull();
    expect(server.requests('POST /api/trpc/messages.read')).toHaveLength(1);
    expect(server.requests(LIST)).toHaveLength(2);
  });

  it('全部标为已读', async () => {
    serve(many);
    server.on({ 'POST /api/trpc/messages.readAll': { affected: 2, globalUnread: 0 } });
    renderPage(<EventsPage />);
    fireEvent.click(await screen.findByRole('button', { name: '全部标为已读' }));
    expect(await screen.findByText('全部日志已标为已读')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '更多操作 程序日志' }));
    await screen.findByRole('menuitem', { name: '导出当前页' });
    expect(screen.queryByRole('menuitem', { name: '当前页标为已读' })).toBeNull();
  });

  it('清空前要确认', async () => {
    serve(many);
    server.on({ 'POST /api/trpc/messages.clear': { affected: 2, globalUnread: 0 } });
    renderPage(<EventsPage />);
    await screen.findByRole('button', { name: /事件 1/ });
    await chooseFromMenu('程序日志', '清空日志');
    expect(server.writes()).toEqual([]);
    await confirmWith('清空');
    expect(await screen.findByText('程序日志已清空')).toBeTruthy();
  });

  it('导出当前页的记录和筛选条件', async () => {
    serve([event({ id: 7 })]);
    const files: Blob[] = [];
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: (file: Blob) => { files.push(file); return 'blob:test'; }, revokeObjectURL: () => {} }));
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    renderPage(<EventsPage />);
    await screen.findByRole('button', { name: /事件 7/ });
    await chooseFromMenu('程序日志', '导出当前页');
    expect(files).toHaveLength(1);
    const text = await new Promise<string>((resolve) => {
      const reader = new FileReader();
      reader.onload = () => resolve(String(reader.result));
      reader.readAsText(files[0]!);
    });
    expect(JSON.parse(text)).toMatchObject({ level: 'all', items: [{ id: 7 }] });
  });

  it('成功事件的英文说明原样显示，失败和跳过的才按报错转换', async () => {
    serve([
      event({ id: 1, title: '签到成功', message: 'alice @ demo: Check-in successful' }),
      event({ id: 2, title: '签到失败', level: 'error', message: 'alice @ demo: fetch failed' }),
      event({ id: 3, title: 'checkin skipped', message: 'alice @ demo: fetch failed' }),
    ]);
    renderPage(<EventsPage />);
    const row = await screen.findByRole('button', { name: /签到成功/ });
    expect(row.closest('li')!.textContent).toContain('alice @ demo: Check-in successful');
    fireEvent.click(row);
    expect(screen.getByText('alice @ demo: Check-in successful')).toBeTruthy();
    for (const name of [/签到失败/, /跳过签到/]) {
      expect(screen.getByRole('button', { name }).closest('li')!.textContent).toContain('网络连接失败');
    }
  });
});
