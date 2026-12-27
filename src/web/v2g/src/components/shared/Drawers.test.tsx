// @vitest-environment jsdom
import { lazy, useState } from 'react';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { Drawers } from './Drawers';
import { Editor } from './ManagementUi';

setupPageTests();

function Form({ name, onClose, onNext }: { name: string; onClose: () => void; onNext?: () => void }) {
  const [text, setText] = useState('');
  return (
    <Editor title={name} onClose={onClose} onSave={() => {}} footerStart={onNext && <button onClick={onNext}>下一步</button>}>
      <input aria-label="名称" value={text} onChange={(event) => setText(event.target.value)} />
    </Editor>
  );
}

function Page() {
  const [open, setOpen] = useState<'site' | 'connection' | null>(null);
  const close = () => setOpen(null);
  return (
    <>
      <button onClick={() => setOpen('site')}>添加站点</button>
      <Drawers>
        {open === 'site' && <Form name="站点" onClose={close} onNext={() => setOpen('connection')} />}
        {open === 'connection' && <Form name="连接" onClose={close} />}
      </Drawers>
    </>
  );
}

const drawer = (name: string) => screen.findByRole('dialog', { name });
const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));

it('关上后抽屉退场并移除', async () => {
  renderPage(<Page />);
  press('添加站点');
  fireEvent.click(within(await drawer('站点')).getByRole('button', { name: '取消' }));
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
});

it('退场还没播完就重新打开，也是一份新的表单', async () => {
  renderPage(<Page />);
  press('添加站点');
  const first = within(await drawer('站点'));
  fireEvent.change(first.getByLabelText('名称'), { target: { value: '写了一半' } });
  fireEvent.click(first.getByRole('button', { name: '取消' }));
  fireEvent.click(screen.getByRole('button', { name: '添加站点', hidden: true }));
  await waitFor(() => expect(screen.getAllByLabelText<HTMLInputElement>('名称').map((input) => input.value)).toEqual(['']));
});

it('下一个的代码还没下载完时，原来的先留着，到了再换', async () => {
  let arrive = (): void => {};
  const Later = lazy(
    () =>
      new Promise<{ default: typeof Form }>((resolve) => {
        arrive = () => resolve({ default: Form });
      }),
  );
  function Chain() {
    const [step, setStep] = useState(1);
    return (
      <Drawers>
        {step === 1 && <Form name="站点" onClose={() => {}} onNext={() => setStep(2)} />}
        {step === 2 && <Later name="连接" onClose={() => {}} />}
      </Drawers>
    );
  }
  renderPage(<Chain />);
  fireEvent.click(within(await drawer('站点')).getByRole('button', { name: '下一步' }));
  expect(screen.getAllByRole('dialog').map((dialog) => within(dialog).getByRole('heading').textContent)).toEqual(['站点']);
  await act(async () => arrive());
  expect(await drawer('连接')).toBeTruthy();
  expect(screen.queryByRole('dialog', { name: '站点' })).toBeNull();
});

it('一个抽屉接着另一个时，前一个退场，后一个留下', async () => {
  renderPage(<Page />);
  press('添加站点');
  fireEvent.click(within(await drawer('站点')).getByRole('button', { name: '下一步' }));
  expect(await drawer('连接')).toBeTruthy();
  await waitFor(() => expect(screen.queryByRole('dialog', { name: '站点' })).toBeNull());
  expect(screen.getByRole('dialog', { name: '连接' })).toBeTruthy();
});
