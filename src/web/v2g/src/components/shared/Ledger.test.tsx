// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Button } from '@/components/ui/button';
import { chooseOption, renderPage, setupPageTests } from '@/testing/page';
import { useFilters } from './address';
import { Ledger, TileWall } from './Ledger';

setupPageTests();

interface Row {
  id: string;
  name: string;
  on: boolean;
}
const rows = (count: number): Row[] =>
  Array.from({ length: count }, (_, index) => ({
    id: String(index + 1),
    name: `记录 ${index + 1}`,
    on: index % 2 === 0,
  }));
const nameOf = (row: Row) => row.name;
const line = (row: Row) => ({ name: row.name });
const names = () => screen.queryAllByRole('listitem').map((item) => item.textContent);
const search = () => screen.getByRole<HTMLInputElement>('searchbox', { name: '搜索记录' });

describe('列表', () => {
  it('只有几条记录时不显示搜索、分段和翻页', () => {
    renderPage(
      <Ledger
        rows={rows(5)}
        label="记录"
        searchText={nameOf}
        line={line}
        views={{ label: '状态', value: 'all', onChange: () => {}, items: [{ id: 'all', label: '全部', count: 5 }, { id: 'on', label: '启用', count: 3 }] }}
      />,
    );
    expect(names()).toHaveLength(5);
    expect(screen.queryByRole('searchbox')).toBeNull();
    expect(screen.queryByRole('group', { name: '状态' })).toBeNull();
    expect(screen.queryByRole('navigation', { name: '分页' })).toBeNull();
  });

  it('页面要求常驻搜索时，空列表也保留搜索框和空状态说明', () => {
    renderPage(<Ledger rows={[]} label="记录" alwaysShowSearch searchText={nameOf} line={line} empty="还没有记录" />);
    expect(search().value).toBe('');
    expect(screen.getByText('还没有记录')).toBeTruthy();
    expect(screen.queryByText('没有匹配的记录')).toBeNull();
  });

  it('按名称搜索，不分大小写；没有结果时可以清除', async () => {
    const list = [...rows(6), { id: 'x', name: 'Alpha', on: true }];
    renderPage(<Ledger rows={list} label="记录" searchText={nameOf} line={line} empty="还没有记录" />);
    fireEvent.change(search(), { target: { value: ' alpha ' } });
    await waitFor(() => expect(names()).toEqual(['Alpha']));
    fireEvent.change(search(), { target: { value: '不存在' } });
    expect(await screen.findByText('没有匹配的记录')).toBeTruthy();
    expect(screen.queryByText('还没有记录')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '清除筛选' }));
    await waitFor(() => expect(names()).toHaveLength(7));
    expect(search().value).toBe('');
  });

  it('没有数据、读取中、读取失败和筛选无结果各不相同', () => {
    const props = { rows: [] as Row[], label: '记录', searchText: nameOf, line, empty: '还没有记录' };
    const blank = renderPage(<Ledger {...props} />);
    expect(screen.getByText('还没有记录')).toBeTruthy();
    blank.unmount();
    const loading = renderPage(<Ledger {...props} status="loading" />);
    expect(screen.getByRole('status').textContent).toBe('正在读取…');
    expect(screen.queryByText('还没有记录')).toBeNull();
    loading.unmount();
    const failed = renderPage(<Ledger {...props} status="error" />);
    expect(screen.queryByText('还没有记录')).toBeNull();
    expect(screen.queryByText('没有匹配的记录')).toBeNull();
    failed.unmount();
    const onClearFilters = vi.fn();
    renderPage(<Ledger {...props} hasFilters onClearFilters={onClearFilters} />);
    expect(screen.getByText('没有匹配的记录')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '清除筛选' }));
    expect(onClearFilters).toHaveBeenCalledOnce();
  });

  it('数量为 0 的分段不显示，正在看的分段除外', () => {
    function Page() {
      const [value, setValue] = useState('all');
      const list = rows(8).filter((row) => value !== 'on' || row.on);
      return (
        <Ledger
          rows={list}
          label="记录"
          searchText={nameOf}
          line={line}
          hasFilters={value !== 'all'}
          views={{
            label: '状态',
            value,
            onChange: setValue,
            items: [
              { id: 'all', label: '全部', count: 8 },
              { id: 'on', label: '启用', count: 4 },
              { id: 'bad', label: '异常', count: 0 },
            ],
          }}
        />
      );
    }
    renderPage(<Page />);
    const views = within(screen.getByRole('group', { name: '状态' }));
    expect(views.queryByRole('button', { name: /异常/ })).toBeNull();
    fireEvent.click(views.getByRole('button', { name: /启用/ }));
    expect(names()).toEqual(['记录 1', '记录 3', '记录 5', '记录 7']);
  });

  it('翻页，改每页数量或搜索后回到第一页', async () => {
    renderPage(<Ledger rows={rows(45)} label="记录" searchText={nameOf} line={line} />);
    const pager = within(screen.getByRole('navigation', { name: '分页' }));
    const button = (name: string) => pager.getByRole<HTMLButtonElement>('button', { name });
    expect(names()).toHaveLength(20);
    expect(button('上一页').disabled).toBe(true);
    fireEvent.click(button('下一页'));
    fireEvent.click(button('下一页'));
    expect(names()).toEqual(['记录 41', '记录 42', '记录 43', '记录 44', '记录 45']);
    expect(button('下一页').disabled).toBe(true);
    await chooseOption('每页显示数量', '每页 50');
    await waitFor(() => expect(names()).toHaveLength(45));
    await chooseOption('每页显示数量', '每页 20');
    fireEvent.click(button('下一页'));
    expect(names()[0]).toBe('记录 21');
    fireEvent.change(search(), { target: { value: '记录' } });
    await waitFor(() => expect(names()[0]).toBe('记录 1'));
  });

  it('页面自己的筛选变了也回到第一页，数据刷新则留在原页', async () => {
    function Page() {
      const filters = useFilters({ brand: ['a', 'b'] });
      const [list, setList] = useState(() => rows(60));
      return (
        <>
          <button onClick={() => filters.set({ brand: 'b' })}>换品牌</button>
          <button onClick={() => setList(rows(60))}>刷新</button>
          <Ledger rows={list} label="记录" searchText={nameOf} line={line} />
        </>
      );
    }
    const page = renderPage(<Page />);
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    const second = names();
    fireEvent.click(screen.getByRole('button', { name: '刷新' }));
    expect(names()).toEqual(second);
    fireEvent.click(screen.getByRole('button', { name: '换品牌' }));
    await waitFor(() => expect(names()[0]).toBe('记录 1'));
    expect(page.address()).toBe('/?brand=b');
  });

  it('记录变少后停在最后一页，不出现空白页', () => {
    function Page() {
      const [count, setCount] = useState(45);
      return (
        <>
          <button onClick={() => setCount(22)}>变少</button>
          <Ledger rows={rows(count)} label="记录" searchText={nameOf} line={line} />
        </>
      );
    }
    renderPage(<Page />);
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    fireEvent.click(screen.getByRole('button', { name: '变少' }));
    expect(names()).toEqual(['记录 21', '记录 22']);
  });
});

describe('批量选择', () => {
  function Page({ onRun, initial = 25 }: { onRun: (ids: string[]) => void; initial?: number }) {
    const [list, setList] = useState(rows(initial));
    return (
      <Ledger
        rows={list}
        label="记录"
        searchText={nameOf}
        line={line}
        batch={(ids, drop) => (
          <>
            <Button onClick={() => onRun(ids)}>执行</Button>
            <Button onClick={() => setList((current) => current.filter((row) => !ids.includes(row.id)))}>删掉</Button>
            <Button onClick={() => drop(ids)}>完成</Button>
            <Button onClick={() => drop(ids.slice(1))}>剩一条</Button>
          </>
        )}
      />
    );
  }
  const bar = () => within(screen.getByRole('toolbar', { name: '批量操作' }));
  const pick = (name: string) => fireEvent.click(screen.getByRole('checkbox', { name: `选择 ${name}` }));

  it('全选本页只选当前页，翻页后再选会累加', () => {
    const onRun = vi.fn();
    renderPage(<Page onRun={onRun} />);
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    pick('记录 2');
    expect(bar().getByText('已选 1')).toBeTruthy();
    fireEvent.click(bar().getByRole('button', { name: '全选本页' }));
    expect(bar().getByText('已选 20')).toBeTruthy();
    expect(bar().queryByRole('button', { name: '全选本页' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: '下一页' }));
    pick('记录 21');
    fireEvent.click(bar().getByRole('button', { name: '执行' }));
    expect(onRun.mock.calls[0]![0]).toHaveLength(21);
  });

  it('再点一次取消选择，操作完成后收起', () => {
    renderPage(<Page onRun={() => {}} />);
    pick('记录 1');
    pick('记录 1');
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
    pick('记录 1');
    fireEvent.click(bar().getByRole('button', { name: '完成' }));
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
  });

  it('没做成的继续选着', () => {
    renderPage(<Page onRun={() => {}} />);
    for (const name of ['记录 1', '记录 2', '记录 3']) pick(name);
    fireEvent.click(bar().getByRole('button', { name: '剩一条' }));
    expect(bar().getByText('已选 1')).toBeTruthy();
    expect(screen.getByRole('checkbox', { name: '选择 记录 1' }).getAttribute('aria-checked')).toBe('true');
    fireEvent.click(bar().getByRole('button', { name: '完成' }));
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
  });

  it('取消选择后，焦点回到“批量选择”按钮', () => {
    renderPage(<Page onRun={() => {}} />);
    pick('记录 1');
    const cancel = bar().getByRole('button', { name: '取消选择' });
    cancel.focus();
    fireEvent.click(cancel);
    expect(document.activeElement).toBe(screen.getByRole('button', { name: '批量选择' }));
  });

  it('已经不在的记录不再算进去', () => {
    renderPage(<Page onRun={() => {}} />);
    pick('记录 1');
    pick('记录 2');
    fireEvent.click(bar().getByRole('button', { name: '删掉' }));
    expect(screen.queryByRole('toolbar', { name: '批量操作' })).toBeNull();
  });

  it('显式筛选只移除隐藏项，清除筛选后不会重新选中', () => {
    const run = vi.fn();
    function Filtered() {
      const [onlyOn, setOnlyOn] = useState(false);
      return <>
        <button onClick={() => setOnlyOn(!onlyOn)}>切换筛选</button>
        <Ledger
          rows={rows(6).filter((row) => !onlyOn || row.on)}
          label="记录"
          hasFilters={onlyOn}
          searchText={nameOf}
          line={line}
          batch={(ids) => <Button onClick={() => run(ids)}>执行</Button>}
        />
      </>;
    }
    renderPage(<Filtered />);
    pick('记录 1');
    pick('记录 2');
    const filter = screen.getByRole('button', { name: '切换筛选' });
    fireEvent.click(filter);
    expect(bar().getByText('已选 1')).toBeTruthy();
    fireEvent.click(filter);
    expect(screen.getByRole('checkbox', { name: '选择 记录 2' }).getAttribute('aria-checked')).toBe('false');
    fireEvent.click(bar().getByRole('button', { name: '执行' }));
    expect(run).toHaveBeenCalledWith(['1']);
  });

  it('只有一条记录时没有批量选择', () => {
    renderPage(<Page onRun={() => {}} initial={1} />);
    expect(screen.queryByRole('button', { name: '批量选择' })).toBeNull();
  });
});

describe('卡片墙', () => {
  it('已完成的整张卡片连同选过的连接一起取消选择，别的卡片和连接继续选着', () => {
    renderPage(
      <TileWall
        rows={rows(3)}
        label="记录"
        searchText={nameOf}
        nameOf={nameOf}
        itemIds={(row) => [`${row.id}-a`]}
        batch={(_, drop) => <Button onClick={() => drop(['1'])}>完成第一项</Button>}
        tile={(row, slot) => (
          <>
            {slot.picker}
            {slot.itemPicker(`${row.id}-a`, `${row.name} 的连接`)}
          </>
        )}
      />,
    );
    const choice = (name: string) => screen.getByRole('checkbox', { name: `选择 ${name}` });
    for (const name of ['记录 1 的连接', '记录 1', '记录 2 的连接', '记录 3']) fireEvent.click(choice(name));
    expect(screen.getByText('已选 3')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: '完成第一项' }));
    expect(screen.getByText('已选 2')).toBeTruthy();
    expect(choice('记录 1 的连接').getAttribute('aria-checked')).toBe('false');
    expect(choice('记录 2 的连接').getAttribute('aria-checked')).toBe('true');
    expect(choice('记录 3').getAttribute('aria-checked')).toBe('true');
  });

  it('把搜索词交给卡片；选中整张卡片后，里面的记录不重复计数', async () => {
    renderPage(
      <TileWall
        rows={rows(6)}
        label="记录"
        searchText={nameOf}
        nameOf={nameOf}
        itemIds={(row) => [`${row.id}-a`]}
        batch={() => null}
        tile={(row, slot) => (
          <div>
            {slot.picker}
            {slot.itemPicker(`${row.id}-a`, `${row.name} 的连接`)}
            <span>{slot.query ? `找 ${slot.query}` : row.name}</span>
          </div>
        )}
      />,
    );
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 记录 1 的连接' }));
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 记录 2 的连接' }));
    expect(screen.getByText('已选 2')).toBeTruthy();
    fireEvent.click(screen.getByRole('checkbox', { name: '选择 记录 1' }));
    // 记录 1 和记录 2 的连接。
    expect(screen.getByText('已选 2')).toBeTruthy();
    fireEvent.change(search(), { target: { value: '记录 3' } });
    expect(await screen.findByText('找 记录 3')).toBeTruthy();
    expect(names()).toHaveLength(1);
  });
});
