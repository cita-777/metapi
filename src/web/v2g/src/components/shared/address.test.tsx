// @vitest-environment jsdom
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { useNavigate } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { readId, useAddress, useAddressQuery, useDrawerAddress, useFilters, usePaging } from './address';

setupPageTests();

let closeLater = () => {};

function List() {
  const navigate = useNavigate();
  const search = useAddressQuery();
  const paging = usePaging([20, 50]);
  const { values, set, setter, clear } = useFilters({
    view: ['all', 'disabled'],
    group: null,
    state: [null, 'ready'],
  });
  const drawer = useDrawerAddress(['edit', 'create']);
  if (drawer.isOpen) closeLater = drawer.close;
  return (
    <>
      <input aria-label="搜索" value={search.text} onChange={(event) => search.setText(event.target.value)} />
      <output aria-label="条件">
        {[values.view, values.group ?? '不限', values.state ?? '不限', `第 ${paging.page} 页`, `每页 ${paging.size}`].join(' ')}
      </output>
      <output aria-label="抽屉">{drawer.isOpen ? (drawer.params.get('edit') ?? '新建') : '关闭'}</output>
      <button onClick={() => setter('view')('disabled')}>只看停用</button>
      <button onClick={() => set({ view: 'all' })}>看全部</button>
      <button onClick={() => set({ group: '' })}>未分组</button>
      <button onClick={() => paging.setPage(3)}>第三页</button>
      <button onClick={() => paging.setSize(50)}>每页五十</button>
      <button
        onClick={() => {
          search.setText('');
          clear();
        }}
      >
        清除
      </button>
      <button onClick={() => drawer.open({ edit: 1 })}>打开 1</button>
      <button onClick={() => drawer.open({ edit: 2 })}>打开 2</button>
      <button onClick={drawer.close}>关上</button>
      <button
        onClick={() => {
          drawer.close();
          drawer.open({ create: 1 });
        }}
      >
        关上再新建
      </button>
      <button onClick={() => void navigate('/list?q=别处')}>别处来的搜索</button>
      <button onClick={() => void navigate(-1)}>后退</button>
    </>
  );
}

function Pages() {
  const navigate = useNavigate();
  return (
    <>
      <List />
      <button onClick={() => void navigate(-1)}>浏览器后退</button>
    </>
  );
}

const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const input = () => screen.getByRole<HTMLInputElement>('textbox', { name: '搜索' });
const type = (value: string) => fireEvent.change(input(), { target: { value } });
const shown = (name: string) => screen.getByRole('status', { name }).textContent;

it('筛选、页码和每页数量从地址读，不认识的值当作默认', () => {
  const page = renderPage(<List />, { path: '/list?view=disabled&group=&state=ready&page=2&size=50&q=超时' });
  expect(shown('条件')).toBe('disabled  ready 第 2 页 每页 50');
  expect(input().value).toBe('超时');
  page.unmount();
  renderPage(<List />, { path: '/list?view=x&state=y&page=-1&size=7' });
  expect(shown('条件')).toBe('all 不限 不限 第 1 页 每页 20');
});

it('默认值不写进地址，改筛选回到第一页', async () => {
  const page = renderPage(<List />, { path: '/list?page=4&keep=1' });
  click('只看停用');
  await waitFor(() => expect(page.address()).toBe('/list?keep=1&view=disabled'));
  click('未分组');
  await waitFor(() => expect(page.address()).toBe('/list?keep=1&view=disabled&group='));
  click('看全部');
  click('第三页');
  await waitFor(() => expect(page.address()).toBe('/list?keep=1&group=&page=3'));
  click('每页五十');
  await waitFor(() => expect(page.address()).toBe('/list?keep=1&group=&size=50'));
});

it('输入时立即显示，停下来再写进地址；这期间改筛选会带上它', () => {
  vi.useFakeTimers();
  const page = renderPage(<List />, { path: '/list?page=2' });
  type('超');
  type('超时');
  expect(input().value).toBe('超时');
  expect(page.address()).toBe('/list?page=2');
  act(() => vi.advanceTimersByTime(250));
  expect(decodeURIComponent(page.address())).toBe('/list?q=超时');
  type('超时了');
  click('只看停用');
  expect(decodeURIComponent(page.address())).toBe('/list?q=超时了&view=disabled');
  expect(input().value).toBe('超时了');
  type('');
  expect(page.address()).toBe('/list?view=disabled');
});

it('上一次搜索的地址稍后生效时，保留其间输入的新搜索词', () => {
  vi.useFakeTimers();
  const page = renderPage(<List />, { path: '/list' });
  type('vip');
  act(() => {
    vi.advanceTimersByTime(250);
    type('vip,staff');
  });
  expect(page.address()).toBe('/list?q=vip');
  expect(input().value).toBe('vip,staff');
  act(() => vi.advanceTimersByTime(250));
  expect(decodeURIComponent(page.address())).toBe('/list?q=vip,staff');
});

it('输入中后退，采用上一条地址的搜索词和页码，不再写入未完成的搜索', () => {
  vi.useFakeTimers();
  const page = renderPage(<List />, { path: '/list?q=abc&page=3' });
  click('别处来的搜索');
  type('还在输入');
  act(() => vi.advanceTimersByTime(249));
  click('后退');
  expect(input().value).toBe('abc');
  act(() => vi.advanceTimersByTime(250));
  expect(page.address()).toBe('/list?q=abc&page=3');
  expect(input().value).toBe('abc');
});

it('清除时搜索词和筛选一起去掉', async () => {
  const page = renderPage(<List />, { path: '/list?q=abc&view=disabled&group=x&page=2&keep=1' });
  click('清除');
  await waitFor(() => expect(page.address()).toBe('/list?keep=1'));
  expect(input().value).toBe('');
});

it('从别处带着新的搜索词过来时，输入框跟着变', async () => {
  renderPage(<List />, { path: '/list?q=abc' });
  click('别处来的搜索');
  await waitFor(() => expect(input().value).toBe('别处'));
  click('后退');
  await waitFor(() => expect(input().value).toBe('abc'));
});

it('打开抽屉后，后退就是关闭；开着时换一条不多记历史', async () => {
  const page = renderPage(<Pages />, { path: '/list?view=disabled' });
  click('打开 1');
  await waitFor(() => expect(shown('抽屉')).toBe('1'));
  expect(page.address()).toBe('/list?view=disabled&edit=1');
  click('打开 2');
  await waitFor(() => expect(shown('抽屉')).toBe('2'));
  click('浏览器后退');
  await waitFor(() => expect(page.address()).toBe('/list?view=disabled'));
  expect(shown('抽屉')).toBe('关闭');
});

it('开着抽屉时改过的筛选，关闭后保留', async () => {
  const page = renderPage(<List />, { path: '/list' });
  click('打开 1');
  await waitFor(() => expect(shown('抽屉')).toBe('1'));
  click('只看停用');
  await waitFor(() => expect(page.address()).toBe('/list?edit=1&view=disabled'));
  click('关上');
  await waitFor(() => expect(page.address()).toBe('/list?view=disabled'));
  expect(shown('抽屉')).toBe('关闭');
});

it('还没写进地址的搜索词，打开抽屉再退回来仍然在', async () => {
  const page = renderPage(<List />, { path: '/list' });
  type('abc');
  click('打开 1');
  await waitFor(() => expect(page.address()).toBe('/list?q=abc&edit=1'));
  click('后退');
  await waitFor(() => expect(page.address()).toBe('/list?q=abc'));
  expect(input().value).toBe('abc');
});

it('从链接直接打开的抽屉，关闭时只去掉自己的参数', async () => {
  const page = renderPage(<List />, { path: '/list?edit=1&q=abc' });
  expect(shown('抽屉')).toBe('1');
  click('关上');
  await waitFor(() => expect(page.address()).toBe('/list?q=abc'));
});

it('关上以后紧接着打开另一个', async () => {
  const page = renderPage(<List />, { path: '/list' });
  click('打开 1');
  await waitFor(() => expect(shown('抽屉')).toBe('1'));
  click('关上再新建');
  await waitFor(() => expect(page.address()).toBe('/list?create=1'));
  expect(shown('抽屉')).toBe('新建');
  click('后退');
  await waitFor(() => expect(page.address()).toBe('/list'));
});

it('保存完成时抽屉已经关了，不会再退一步', async () => {
  const page = renderPage(<List />, { path: '/list' });
  click('打开 1');
  await waitFor(() => expect(shown('抽屉')).toBe('1'));
  const saved = closeLater;
  click('关上');
  await waitFor(() => expect(page.address()).toBe('/list'));
  click('只看停用');
  await waitFor(() => expect(page.address()).toBe('/list?view=disabled'));
  saved();
  click('第三页');
  await waitFor(() => expect(page.address()).toBe('/list?view=disabled&page=3'));
});

/** 新建时要预填的参数和列表的筛选同名，例如 /routes?create=1&model=gpt。 */
function Prefill() {
  const { values, narrowed, set, setter } = useFilters({ model: null, siteId: readId });
  const { params, closing, openDrawer, closeDrawer } = useAddress();
  const navigate = useNavigate();
  return (
    <>
      <output aria-label="条件">{`${values.model ?? '不限'} ${values.siteId ?? '不限'} ${narrowed ? '有筛选' : '无筛选'}`}</output>
      <output aria-label="抽屉">{!closing && params.has('create') ? '新建' : '关闭'}</output>
      <button onClick={() => set({ siteId: '08' })}>不成编号</button>
      <button onClick={() => setter('siteId')('8')}>站点 8</button>
      <button onClick={() => openDrawer(['create'], { create: 1 })}>新建</button>
      <button onClick={() => closeDrawer(['create'], ['model'])}>关上</button>
      <button onClick={() => void navigate(-1)}>后退</button>
    </>
  );
}

it('编号核对过才算筛选，写进去的也一样', async () => {
  const page = renderPage(<Prefill />, { path: '/routes?siteId=1e3' });
  expect(shown('条件')).toBe('不限 不限 无筛选');
  click('站点 8');
  await waitFor(() => expect(page.address()).toBe('/routes?siteId=8'));
  expect(shown('条件')).toBe('不限 8 有筛选');
  click('不成编号');
  await waitFor(() => expect(page.address()).toBe('/routes'));
});

it('链接里带来填表用的参数，关闭后一起去掉；从列表打开的留着', async () => {
  const page = renderPage(<Prefill />, { path: '/routes?create=1&model=gpt' });
  click('关上');
  await waitFor(() => expect(page.address()).toBe('/routes'));
  page.unmount();
  const list = renderPage(<Prefill />, { path: '/routes?model=gpt' });
  click('新建');
  await waitFor(() => expect(list.address()).toBe('/routes?model=gpt&create=1'));
  click('关上');
  await waitFor(() => expect(list.address()).toBe('/routes?model=gpt'));
  expect(shown('抽屉')).toBe('关闭');
});
