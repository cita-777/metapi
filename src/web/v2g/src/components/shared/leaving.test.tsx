// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { BrowserRouter, useLocation } from 'react-router-dom';
import { beforeAll, beforeEach, expect, it } from 'vitest';
import { Input } from '@/components/ui/controls';
import { setupPageTests } from '@/testing/page';
import { I18nProvider } from '../../i18n';
import { useDrawerAddress } from './address';
import { watchBack } from './leaving';
import { Editor, Field } from './ManagementUi';

setupPageTests();

function Form({ onClose }: { onClose: () => void }) {
  const [name, setName] = useState('原来的');
  return (
    <Editor title="连接" draft={{ name }} onClose={onClose} onSave={onClose}>
      <Field label="名称">
        <Input value={name} onChange={(event) => setName(event.target.value)} />
      </Field>
    </Editor>
  );
}

function List() {
  const drawer = useDrawerAddress(['edit']);
  return (
    <>
      <output>{useLocation().search}</output>
      <button onClick={() => drawer.open({ edit: 1 })}>打开</button>
      {drawer.isOpen && <Form onClose={drawer.close} />}
    </>
  );
}

// 和 main.tsx 一样，比路由先登记。
beforeAll(watchBack);

// 只有真实的浏览器历史才有“地址先变、再通知”的后退，内存路由测不到。
beforeEach(() => {
  window.history.replaceState(null, '', '/list?q=abc');
  render(
    <BrowserRouter>
      <I18nProvider>
        <List />
      </I18nProvider>
    </BrowserRouter>,
  );
  fireEvent.click(screen.getByRole('button', { name: '打开' }));
});

const name = () => screen.findByRole<HTMLInputElement>('textbox', { name: '名称' });
const closed = () =>
  waitFor(() => {
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(window.location.search).toBe('?q=abc');
  });

it('没改过时，后退就关闭', async () => {
  await name();
  window.history.back();
  await closed();
});

it('改过以后后退先问；继续编辑时留在原处，内容还在', async () => {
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
  fireEvent.change(await name(), { target: { value: '新的' } });
  fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
  await closed();
  expect(screen.queryByRole('alertdialog')).toBeNull();
});
