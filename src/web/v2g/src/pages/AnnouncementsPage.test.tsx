// @vitest-environment jsdom
import { taskFrame, taskStream } from '../../../test-utils/taskEvents';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { chooseFromMenu, confirmWith, readReceipt, renderPage, server, setupPageTests } from '@/testing/page';
import { site } from '@/testing/records';
import type { AnnouncementItem } from '../../../domain/operationsContracts';
import AnnouncementsPage from './AnnouncementsPage';

setupPageTests();

const LIST = 'POST /api/trpc/messages.announcements';
const READ = 'POST /api/trpc/messages.read';

function notice(value: Partial<AnnouncementItem> = {}): AnnouncementItem {
  const id = value.id ?? 1;
  return {
    id,
    siteId: 1,
    title: `公告 ${id}`,
    content: `正文 ${id}`,
    platform: 'new-api',
    level: 'info',
    sourceUrl: null, sourceKey: String(id), upstreamUpdatedAt: null, lastSeenAt: null, startsAt: null, dismissedAt: null,
    upstreamCreatedAt: '2026-01-02T03:04:05.000Z',
    firstSeenAt: '2026-01-02T04:00:00.000Z',
    readAt: '2026-01-02T05:00:00.000Z',
    endsAt: null,
    ...value,
  };
}

function serve(items: AnnouncementItem[], globalUnread = items.filter((item) => !item.readAt).length) {
  server.on({
    [LIST]: { items, total: items.length, globalUnread, limit: 50, offset: 0 },
    'GET /api/sites': [site({ id: 1, name: '甲站' })],
  });
}

const lastQuery = () => Object.fromEntries(server.requests(LIST).at(-1)!.query);

describe('站点公告', () => {
  it('同步只提交一次，重复完成事件只刷新一次，通知失败不提示全部成功', async () => {
    serve([notice()]);
    const frame = taskFrame('notice-sync', { warning: '部分通知未送达', result: {
      scannedSites: 1, inserted: 1, updated: 0, unsupported: 0, notifications: 0, notificationFailures: 1,
      events: 1, failed: 0, failedSites: [], warning: '部分通知未送达', unread: { announcements: 1, events: 1 },
    } });
    server.on({
      'POST /api/trpc/messages.sync': { taskId: 'notice-sync', reused: true },
      'GET /api/trpc/tasks.watch': taskStream(frame, frame),
    });
    renderPage(<AnnouncementsPage />);
    await screen.findByRole('button', { name: /公告 1/ });
    const sync = screen.getByRole('button', { name: '同步' });
    fireEvent.click(sync);
    fireEvent.click(sync);
    expect(await screen.findByText('部分通知未送达')).toBeTruthy();
    expect(screen.queryByText('公告已同步')).toBeNull();
    await waitFor(() => expect(server.requests(LIST)).toHaveLength(2));
    expect(server.requests('POST /api/trpc/messages.sync')).toHaveLength(1);
    expect(server.requests('GET /api/trpc/tasks.watch')).toHaveLength(1);
  });

  it('没读过的警告除了灯的颜色，也写进名称里', async () => {
    serve([notice({ id: 1 }), notice({ id: 2, level: 'warning', readAt: null })]);
    renderPage(<AnnouncementsPage />);
    expect((await screen.findByRole('button', { name: /公告 2/ })).textContent).toContain('，警告，未读');
    expect(screen.getByRole('button', { name: /公告 1/ }).textContent).not.toContain('警告');
  });

  it('宽屏不自动打开公告，点开没读过的才标为已读', async () => {
    serve([notice({ id: 1, readAt: null }), notice({ id: 2, readAt: null })]);
    server.on({ [READ]: readReceipt });
    renderPage(<AnnouncementsPage />);
    await screen.findByRole('button', { name: /公告 1/ });
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(server.writes()).toEqual([]);
    fireEvent.click(screen.getByRole('button', { name: /公告 2/ }));
    expect(await screen.findByRole('dialog', { name: '公告 2' })).toBeTruthy();
    await vi.waitFor(() => expect(server.requests(LIST)).toHaveLength(2));
    expect(server.requests(READ).map(({ body }) => body)).toEqual([{ kind: 'announcements', ids: [2] }]);
  });

  it('正文按 Markdown 排版，脚本和不安全的链接去掉', async () => {
    serve([notice({ content: '# 标题\n\n- 甲\n- 乙\n\n[文档](https://docs.example.test) [其他](javascript:void)' })]);
    renderPage(<AnnouncementsPage />);
    fireEvent.click(await screen.findByRole('button', { name: /公告 1/ }));
    const article = await screen.findByRole('dialog', { name: '公告 1' });
    expect(within(article).getByRole('heading', { name: '标题' })).toBeTruthy();
    expect(within(article).getAllByRole('listitem').map((item) => item.textContent)).toEqual(['甲', '乙']);
    expect(within(article).getAllByRole('link').map((link) => link.getAttribute('href'))).toEqual(['https://docs.example.test']);
  });

  it('只有完整网址才能查看原文', async () => {
    serve([notice({ id: 1, sourceUrl: 'https://site.example.test/notice' }), notice({ id: 2, sourceUrl: '/api/notice' })]);
    renderPage(<AnnouncementsPage />);
    fireEvent.click(await screen.findByRole('button', { name: /公告 1/ }));
    expect((await screen.findByText('查看原文')).closest('a')?.getAttribute('href')).toBe('https://site.example.test/notice');
    fireEvent.click(screen.getByRole('button', { name: '下一条' }));
    await screen.findByRole('dialog', { name: '公告 2' });
    expect(screen.queryByText('查看原文')).toBeNull();
  });

  it.each(['detail', 'focusAnnouncementId'])('通过 %s 打开页外未读公告，等到详情后只标记一次', async (param) => {
    serve([notice({ id: 1 })]);
    const detail = 'GET /api/trpc/messages.announcement';
    let load!: (value: AnnouncementItem) => void;
    const pending = new Promise<AnnouncementItem>((resolve) => { load = resolve; });
    server.on({
      [detail]: () => pending,
      [READ]: readReceipt,
    });
    renderPage(<AnnouncementsPage />, { path: `/site-announcements?${param}=30` });
    await vi.waitFor(() => expect(server.requests(detail)).toHaveLength(1));
    expect(server.writes()).toEqual([]);
    load(notice({ id: 30, title: '较早的公告', readAt: null }));
    expect(await screen.findByRole('dialog', { name: '较早的公告' })).toBeTruthy();
    await vi.waitFor(() => expect(server.requests(LIST)).toHaveLength(2));
    expect(server.requests(READ).map(({ body }) => body)).toEqual([{ kind: 'announcements', ids: [30] }]);
  });

  it('通过链接打开已读公告、切换到另一条已读公告时都不重复标记', async () => {
    serve([notice({ id: 30 }), notice({ id: 31 })]);
    renderPage(<AnnouncementsPage />, { path: '/site-announcements?focusAnnouncementId=30' });
    await screen.findByRole('dialog', { name: '公告 30' });
    fireEvent.click(screen.getByRole('button', { name: '下一条' }));
    await screen.findByRole('dialog', { name: '公告 31' });
    expect(server.writes()).toEqual([]);
  });

  it('正在读的公告写进地址，关闭后再筛选不会带上旧详情', async () => {
    serve([1, 2, 3, 4, 5, 6].map((id) => notice({ id, readAt: null })));
    server.on({ [READ]: readReceipt });
    const page = renderPage(<AnnouncementsPage />, { path: '/site-announcements' });
    fireEvent.click(await screen.findByRole('button', { name: /公告 2/ }));
    await screen.findByRole('dialog', { name: '公告 2' });
    expect(page.address()).toBe('/site-announcements?detail=2');
    fireEvent.click(screen.getByRole('button', { name: '关闭公告 2' }));
    await waitFor(() => expect(page.address()).toBe('/site-announcements'));
    fireEvent.click(await screen.findByRole('button', { name: /^未读/ }));
    await waitFor(() => expect(page.address()).toBe('/site-announcements?view=unread'));
    await screen.findByRole('button', { name: /公告 1/ });
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('手机上点开后在抽屉里阅读', async () => {
    serve([notice({ id: 1 })]);
    renderPage(<AnnouncementsPage />, { width: 390 });
    fireEvent.click(await screen.findByRole('button', { name: /公告 1/ }));
    const drawer = await screen.findByRole('dialog', { name: '公告 1' });
    expect(within(drawer).getByText('正文 1')).toBeTruthy();
  });

  it('可以只看已读的，也可以只把当前页标为已读', async () => {
    serve([1, 2, 3, 4, 5, 6].map((id) => notice({ id, readAt: id < 3 ? null : '2026-01-02T05:00:00.000Z' })), 8);
    server.on({ [READ]: readReceipt });
    renderPage(<AnnouncementsPage />);
    await screen.findByRole('button', { name: /公告 1/ });
    await chooseFromMenu('站点公告', '当前页标为已读');
    expect(await screen.findByText('当前页已标为已读')).toBeTruthy();
    expect(server.requests(READ)[0]!.body).toEqual({ kind: 'announcements', ids: [1, 2] });
    fireEvent.click(screen.getByRole('button', { name: '已读' }));
    await waitFor(() => expect(lastQuery()).toMatchObject({ read: 'true' }));
  });

  it('清空前要确认', async () => {
    serve([notice()]);
    server.on({ 'POST /api/trpc/messages.clear': { affected: 2, globalUnread: 0 } });
    renderPage(<AnnouncementsPage />);
    await screen.findByRole('button', { name: /公告 1/ });
    await chooseFromMenu('站点公告', '清空公告');
    expect(server.writes()).toEqual([]);
    await confirmWith('清空');
    expect(await screen.findByText('公告已清空')).toBeTruthy();
  });

  it('英文界面翻译自动起的标题，站点自己写的标题不变', async () => {
    localStorage.setItem('app_language', 'en');
    serve([
      notice({ id: 1, sourceKey: 'notice:abc', title: '站点公告' }),
      notice({ id: 2, sourceKey: 'announcement:11', title: '公告 11' }),
      notice({ id: 3, sourceKey: 'announcement:12', title: '维护通知' }),
    ]);
    renderPage(<AnnouncementsPage />);
    expect(await screen.findByRole('button', { name: /Site notice/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /Announcement 11/ })).toBeTruthy();
    expect(screen.getByRole('button', { name: /维护通知/ })).toBeTruthy();
  });
});
