// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { Feed, useFeedState } from './Feed';
import type { ListStatus } from './ManagementUi';

setupPageTests();

interface Item {
  id: number;
  at: string | null;
}
type Result = { rows?: Item[]; total?: number; status: ListStatus };

const day = (offset: number) => {
  const date = new Date();
  date.setHours(12, 0, 0, 0);
  date.setDate(date.getDate() - offset);
  return date.toISOString();
};
const items = (count: number, from = 1): Item[] =>
  Array.from({ length: count }, (_, index) => ({ id: from + index, at: day(0) }));

function Page({ load, narrowed = false, onClear = () => {}, aside }: {
  load: (query: { q: string; offset: number; limit: number }) => Result;
  narrowed?: boolean;
  onClear?: () => void;
  aside?: (rows: readonly Item[], whole: boolean) => string;
}) {
  const feed = useFeedState({ pageSize: 25 });
  const { rows, total, status } = load(feed);
  return (
    <Feed
      label="记录"
      feed={feed}
      rows={rows}
      total={total}
      status={status}
      dateOf={(row) => row.at}
      aside={aside}
      narrowed={narrowed}
      onClear={onClear}
      empty="还没有记录"
    >
      {(row) => <span>第 {row.id} 条</span>}
    </Feed>
  );
}

it('按天分组，今天和昨天直接写名称', () => {
  const rows = [
    { id: 1, at: day(0) },
    { id: 2, at: day(0) },
    { id: 3, at: day(1) },
    { id: 5, at: day(1) },
    { id: 4, at: null },
  ];
  renderPage(<Page load={() => ({ rows, total: rows.length, status: 'ready' })} />);
  expect(within(screen.getByRole('region', { name: '今天' })).getAllByRole('listitem')).toHaveLength(2);
  expect(within(screen.getByRole('region', { name: '昨天' })).getByText('第 3 条')).toBeTruthy();
  expect(within(screen.getByRole('region', { name: '时间未知' })).getByText('第 4 条')).toBeTruthy();
});

const sparse = items(4).map((item, index) => ({ ...item, at: day(index) }));

it('每天只有一条记录时，仍在各自的日期标题里显示当天合计', () => {
  renderPage(
    <Page
      load={() => ({ rows: sparse, total: sparse.length, status: 'ready' })}
      aside={(rows, whole) => whole ? `奖励 ${rows[0]?.id}` : '部分'}
    />,
  );
  expect(screen.getAllByRole('heading', { level: 2, name: /奖励/ })).toHaveLength(4);
  expect(screen.getByRole('heading', { name: /今天\s*奖励 1/ })).toBeTruthy();
  expect(screen.getByRole('heading', { name: /昨天\s*奖励 2/ })).toBeTruthy();
});

it('没有合计时，稀疏的记录仍按紧凑模式显示', () => {
  renderPage(<Page load={() => ({ rows: sparse, total: sparse.length, status: 'ready' })} />);
  expect(screen.queryByRole('heading', { level: 2 })).toBeNull();
  expect(within(screen.getByRole('region', { name: '记录' })).getAllByRole('listitem')).toHaveLength(4);
});

it('翻页改变请求的位置，换搜索词回到第一页', async () => {
  const load = vi.fn(({ offset, limit }: { offset: number; limit: number }) => ({
    rows: items(limit, offset + 1),
    total: 80,
    status: 'ready' as const,
  }));
  renderPage(<Page load={load} />);
  fireEvent.click(screen.getByRole('button', { name: '下一页' }));
  expect(screen.getByText('第 26 条')).toBeTruthy();
  fireEvent.change(screen.getByRole('searchbox', { name: '搜索记录' }), { target: { value: '超时' } });
  expect(await screen.findByText('第 1 条')).toBeTruthy();
  expect(load.mock.lastCall![0]).toMatchObject({ q: '超时', offset: 0 });
});

it('回到第一页还在读取时，留在屏幕上的第二页首日仍然不是整天', () => {
  const rows = [{ id: 26, at: day(0) }, { id: 27, at: day(1) }];
  const page = renderPage(
    <Page
      load={({ offset }) => offset ? { rows, total: 27, status: 'ready' } : { status: 'loading' }}
      aside={(_, whole) => whole ? '全天' : '部分'}
    />,
    { path: '/list?page=2' },
  );
  fireEvent.click(screen.getByRole('button', { name: '上一页' }));
  expect(page.address()).toBe('/list');
  expect(screen.getByText('第 26 条')).toBeTruthy();
  expect(within(screen.getByRole('region', { name: '今天' })).getByText('部分')).toBeTruthy();
  expect(within(screen.getByRole('region', { name: '昨天' })).getByText('全天')).toBeTruthy();
});

it('记录变少、当前页已经不存在时，跳到最后一页', async () => {
  function Shrinking() {
    const [total, setTotal] = useState(80);
    return (
      <>
        <button onClick={() => setTotal(3)}>变少</button>
        <Page
          load={({ offset, limit }) => ({
            rows: items(Math.max(0, Math.min(limit, total - offset)), offset + 1),
            total,
            status: 'ready',
          })}
        />
      </>
    );
  }
  renderPage(<Shrinking />);
  fireEvent.click(screen.getByRole('button', { name: '下一页' }));
  expect(screen.getByText('第 26 条')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: '变少' }));
  expect(await screen.findByText('第 3 条')).toBeTruthy();
});

it('换条件重新读取时，先留着上一次的结果', async () => {
  renderPage(
    <Page load={({ q }) => (q ? { status: 'loading' } : { rows: items(8), total: 8, status: 'ready' })} />,
  );
  fireEvent.change(screen.getByRole('searchbox', { name: '搜索记录' }), { target: { value: '超时' } });
  await waitFor(() =>
    expect(screen.getByRole<HTMLInputElement>('searchbox', { name: '搜索记录' }).value).toBe('超时'),
  );
  expect(screen.getByText('第 8 条')).toBeTruthy();
});

it('没有记录和筛选无结果分开；清除时搜索词和筛选一起清', async () => {
  const blank = renderPage(<Page load={() => ({ rows: [], total: 0, status: 'ready' })} />);
  expect(screen.getByText('还没有记录')).toBeTruthy();
  expect(screen.queryByRole('searchbox')).toBeNull();
  blank.unmount();
  const onClear = vi.fn();
  renderPage(<Page narrowed onClear={onClear} load={() => ({ rows: [], total: 0, status: 'ready' })} />);
  const search = screen.getByRole<HTMLInputElement>('searchbox', { name: '搜索记录' });
  fireEvent.change(search, { target: { value: '超时' } });
  expect(screen.getByText('没有匹配的记录')).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: '清除筛选' }));
  expect(onClear).toHaveBeenCalledOnce();
  await waitFor(() => expect(search.value).toBe(''));
});

it('读取失败时不说“还没有记录”', () => {
  renderPage(<Page load={() => ({ status: 'error' })} />);
  expect(screen.queryByText('还没有记录')).toBeNull();
});
