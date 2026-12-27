// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { BrowserRouter, useLocation } from 'react-router-dom';
import { beforeAll, expect, it, vi } from 'vitest';
import { Input } from '@/components/ui/controls';
import { setupPageTests } from '@/testing/page';
import { I18nProvider } from '../../i18n';
import { useDrawerAddress } from './address';
import { Drawers } from './Drawers';
import { watchBack } from './leaving';
import { Editor, Field, GuardedLink } from './ManagementUi';

setupPageTests();

function Form({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState('原来的');
  return (
    <Editor title="连接" draft={{ name }} onClose={onClose} onSave={onClose}>
      <Field label="名称">
        <Input value={name} onChange={(event) => setName(event.target.value)} />
      </Field>
      <GuardedLink to="/logs?keyId=3">使用日志</GuardedLink>
    </Editor>
  );
}

function List() {
  const drawer = useDrawerAddress(['edit']);
  const { pathname, search } = useLocation();
  return (
    <>
      <output>{pathname + search}</output>
      <button onClick={() => drawer.open({ edit: 1 })}>打开</button>
      <Drawers>{drawer.isOpen && <Form onClose={drawer.close} />}</Drawers>
    </>
  );
}

// 和 main.tsx 一样，比路由先登记。
beforeAll(watchBack);

// 只有真实的浏览器历史才有“地址先变、再通知”的后退，内存路由测不到。
function renderList() {
  render(
    <BrowserRouter>
      <I18nProvider>
        <List />
      </I18nProvider>
    </BrowserRouter>,
  );
}

function openEditor(direct = false) {
  window.history.replaceState({ idx: 0 }, '', '/previous?tab=2');
  window.history.pushState({ idx: 1 }, '', direct ? '/list?q=abc&edit=1' : '/list?q=abc');
  renderList();
  if (!direct) fireEvent.click(screen.getByRole('button', { name: '打开' }));
}

const name = () => screen.findByRole<HTMLInputElement>('textbox', { name: '名称' });
const closed = (path = '/list?q=abc') =>
  waitFor(() => {
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(window.location.pathname + window.location.search).toBe(path);
    expect(screen.getByText(path)).toBeTruthy();
  });

it('没改过时，后退就关闭', async () => {
  openEditor();
  await name();
  window.history.back();
  await closed();
});

it('改过以后后退先问；继续编辑时留在原处，内容还在', async () => {
  openEditor();
  fireEvent.change(await name(), { target: { value: '新的' } });
  window.history.back();
  const dialog = within(await screen.findByRole('alertdialog'));
  await waitFor(() => expect(window.location.search).toBe('?q=abc&edit=1'));
  fireEvent.click(dialog.getByRole('button', { name: '继续编辑' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect((await name()).value).toBe('新的');
  // 再退一次仍然会问，确认以后才真的离开。
  window.history.back();
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '不保存' }));
  await closed();
});

it('保存成功后关闭，不再追问', async () => {
  openEditor();
  fireEvent.change(await name(), { target: { value: '新的' } });
  fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
  await closed();
  expect(screen.queryByRole('alertdialog')).toBeNull();
});

async function confirmMove(choice: string, delta = -1) {
  fireEvent.change(await name(), { target: { value: '新的' } });
  window.history.go(delta);
  const dialog = within(await screen.findByRole('alertdialog'));
  expect(window.location.search).toBe('?q=abc&edit=1');
  const go = vi.spyOn(window.history, 'go');
  fireEvent.click(dialog.getByRole('button', { name: choice }));
  return go;
}

it.each(['不保存', '保存'])('直链打开编辑器，后退选择“%s”会回到来源页', async (choice) => {
  openEditor(true);
  await confirmMove(choice);
  await closed('/previous?tab=2');
});

it.each(['不保存', '保存'])('列表打开编辑器，后退选择“%s”只退回列表一次', async (choice) => {
  openEditor();
  const go = await confirmMove(choice);
  await closed();
  expect(go).toHaveBeenCalledExactlyOnceWith(-1);
});

it('一次后退两步，保存关掉抽屉后继续回到目标页', async () => {
  openEditor();
  await confirmMove('保存', -2);
  await closed('/previous?tab=2');
});

it('从下一页退回直链编辑器，修改后前进仍会去下一页', async () => {
  window.history.replaceState({ idx: 0 }, '', '/list?q=abc&edit=1');
  window.history.pushState({ idx: 1 }, '', '/next?tab=3');
  const returned = new Promise((resolve) => window.addEventListener('popstate', resolve, { once: true }));
  window.history.back();
  await returned;
  renderList();
  await confirmMove('不保存', 1);
  await closed('/next?tab=3');
});

it('列表打开编辑器，确认保存后等抽屉退回列表，再打开面板里的链接', async () => {
  openEditor();
  fireEvent.change(await name(), { target: { value: '新的' } });
  fireEvent.click(screen.getByRole('link', { name: '使用日志' }));
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '保存' }));
  await closed('/logs?keyId=3');
  window.history.back();
  await closed();
});
