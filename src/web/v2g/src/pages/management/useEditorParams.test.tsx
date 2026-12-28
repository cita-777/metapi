// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen, waitFor } from '@testing-library/react';
import { useNavigate } from 'react-router-dom';
import { expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { useEditorParams } from './useEditorParams';

setupPageTests();

interface Row {
  id: number;
  name?: string;
}
const ROWS: Row[] = [{ id: 1 }, { id: 2 }];

function Harness({ rows }: { rows?: Row[] }) {
  const navigate = useNavigate();
  const { target, open, create, close } = useEditorParams(rows, ['edit', 'focusId'], 'create', ['provider']);
  return (
    <>
      <output>{target === undefined ? '关闭' : target === null ? '新建' : `编辑 ${target.id} ${target.name ?? ''}`.trim()}</output>
      <button onClick={() => open(ROWS[1])}>打开 2</button>
      <button onClick={() => create({ provider: 'codex' })}>新建 Codex</button>
      <button onClick={close}>关闭编辑器</button>
      <button onClick={() => void navigate(-1)}>后退</button>
      <button onClick={() => void navigate('/list?q=demo')}>去别的地址</button>
      <button onClick={() => void navigate('/list?edit=1')}>去编辑地址</button>
    </>
  );
}

function LateRows() {
  const [rows, setRows] = useState<Row[]>();
  return (
    <>
      <Harness rows={rows} />
      <button onClick={() => setRows(ROWS)}>读到记录</button>
      <button onClick={() => setRows(ROWS.map((row) => ({ ...row, name: '新名称' })))}>别人改了名称</button>
    </>
  );
}

const shown = () => screen.getByRole('status').textContent;
const click = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

it.each([
  ['/list', '关闭'],
  ['/list?create=1', '新建'],
  ['/list?edit=2', '编辑 2'],
  ['/list?focusId=1', '编辑 1'],
  // 记录已经被删除时不弹出空的编辑器。
  ['/list?edit=9', '关闭'],
])('%s 打开后是“%s”', async (path, expected) => {
  renderPage(<Harness rows={ROWS} />, { path });
  await waitFor(() => expect(shown()).toBe(expected));
});

it('记录还没读到时先等着，读到后再打开', async () => {
  renderPage(<LateRows />, { path: '/list?edit=2' });
  expect(shown()).toBe('关闭');
  click('读到记录');
  await waitFor(() => expect(shown()).toBe('编辑 2'));
});

it('编辑期间列表刷新不换掉打开的版本，关闭后再打开才是新的', async () => {
  renderPage(<LateRows />, { path: '/list?edit=2' });
  click('读到记录');
  await waitFor(() => expect(shown()).toBe('编辑 2'));
  click('别人改了名称');
  expect(shown()).toBe('编辑 2');
  click('关闭编辑器');
  await waitFor(() => expect(shown()).toBe('关闭'));
  click('打开 2');
  await waitFor(() => expect(shown()).toBe('编辑 2 新名称'));
});

it('关闭时只移除自己的参数，之后还能从同一个地址再打开', async () => {
  const page = renderPage(<Harness rows={ROWS} />, { path: '/list?q=demo&create=1&provider=codex' });
  expect(shown()).toBe('新建');
  click('关闭编辑器');
  await waitFor(() => expect(page.address()).toBe('/list?q=demo'));
  expect(shown()).toBe('关闭');
  click('去编辑地址');
  await waitFor(() => expect(shown()).toBe('编辑 1'));
  click('关闭编辑器');
  await waitFor(() => expect(page.address()).toBe('/list'));
  click('去编辑地址');
  await waitFor(() => expect(shown()).toBe('编辑 1'));
});

it('离开打开编辑器的地址时一起关闭', async () => {
  renderPage(<Harness rows={ROWS} />, { path: '/list?create=1' });
  expect(shown()).toBe('新建');
  click('去别的地址');
  await waitFor(() => expect(shown()).toBe('关闭'));
});

it('由按钮打开的编辑器写进地址，后退或关闭都回到原来的地址', async () => {
  const page = renderPage(<Harness rows={ROWS} />, { path: '/list?q=demo' });
  click('打开 2');
  await waitFor(() => expect(shown()).toBe('编辑 2'));
  expect(page.address()).toBe('/list?q=demo&edit=2');
  click('后退');
  await waitFor(() => expect(shown()).toBe('关闭'));
  expect(page.address()).toBe('/list?q=demo');
  click('新建 Codex');
  await waitFor(() => expect(shown()).toBe('新建'));
  expect(page.address()).toBe('/list?q=demo&create=1&provider=codex');
  click('关闭编辑器');
  await waitFor(() => expect(shown()).toBe('关闭'));
  expect(page.address()).toBe('/list?q=demo');
});
