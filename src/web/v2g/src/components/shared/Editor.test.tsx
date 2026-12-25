// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { Input, SearchField } from '@/components/ui/controls';
import { chooseOption, renderPage, setupPageTests } from '@/testing/page';
import { Choice, Editor, Field, FormSection } from './ManagementUi';

setupPageTests();

describe('编辑抽屉', () => {
  function Page({ onClose = () => {}, onSave = () => {}, saving = false }) {
    const [name, setName] = useState('原来的');
    return (
      <Editor title="连接" draft={{ name }} onClose={onClose} onSave={onSave} saving={saving}>
        <Field label="名称">
          <Input value={name} onChange={(event) => setName(event.target.value)} />
        </Field>
      </Editor>
    );
  }
  const name = () => screen.getByRole<HTMLInputElement>('textbox', { name: '名称' });
  const pressEscape = () => fireEvent.keyDown(name(), { key: 'Escape' });

  it('没有改动时按 Esc 直接关闭', async () => {
    const onClose = vi.fn();
    renderPage(<Page onClose={onClose} />);
    pressEscape();
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
    expect(screen.queryByRole('alertdialog')).toBeNull();
  });

  it('改过之后关闭要确认；继续编辑时内容还在', async () => {
    const onClose = vi.fn();
    renderPage(<Page onClose={onClose} />);
    fireEvent.change(name(), { target: { value: '新的' } });
    pressEscape();
    const dialog = within(await screen.findByRole('alertdialog'));
    expect(dialog.getByText('放弃未保存的更改？')).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.click(dialog.getByRole('button', { name: '继续编辑' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(name().value).toBe('新的');
    fireEvent.click(screen.getByRole('button', { name: '关闭连接' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '放弃更改' }));
    expect(onClose).toHaveBeenCalledOnce();
  });

  it('改回原样后不再确认', async () => {
    const onClose = vi.fn();
    renderPage(<Page onClose={onClose} />);
    fireEvent.change(name(), { target: { value: '新的' } });
    fireEvent.change(name(), { target: { value: '原来的' } });
    pressEscape();
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
  });

  it('保存失败后焦点回到保存按钮', async () => {
    function Failing() {
      const [state, setState] = useState<{ saving: boolean; error?: string }>({ saving: false });
      return (
        <Editor title="连接" onClose={() => {}} onSave={() => setState({ saving: true })} {...state}>
          <Button type="button" onClick={() => setState({ saving: false, error: 'API Key 无效' })}>
            返回失败
          </Button>
        </Editor>
      );
    }
    renderPage(<Failing />);
    const save = screen.getByRole<HTMLButtonElement>('button', { name: '保存更改' });
    save.focus();
    fireEvent.click(save);
    expect(save.disabled).toBe(true);
    // 浏览器会在按钮禁用时移走焦点，jsdom 不会，这里照做。
    save.blur();
    fireEvent.click(screen.getByRole('button', { name: '返回失败' }));
    expect((await screen.findByRole('alert')).textContent).toBe('API Key 无效');
    await waitFor(() => expect(document.activeElement).toBe(save));
  });

  it('保存期间不能重复提交', () => {
    renderPage(<Page saving />);
    expect(screen.getByRole<HTMLButtonElement>('button', { name: '保存中…' }).disabled).toBe(true);
    expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
  });

  it('失败原因和进度都写出来；只查看时没有保存按钮', () => {
    renderPage(<Editor title="详情" onClose={() => {}} error="名称重复" notice="还差一步" />);
    expect(screen.getByRole('alert').textContent).toBe('名称重复');
    expect(screen.getByText('还差一步')).toBeTruthy();
    expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
    expect(screen.getByRole('button', { name: '关闭' })).toBeTruthy();
  });
});

describe('抽屉里的组合框和搜索框', () => {
  function Page({ onClose = () => {}, customHint }: { onClose?: () => void; customHint?: string }) {
    const [model, setModel] = useState('');
    const [query, setQuery] = useState('');
    return (
      <Editor title="密钥" onClose={onClose} onSave={() => {}}>
        <output>{model}</output>
        <Combobox
          aria-label="模型"
          customHint={customHint}
          options={['alpha', 'beta'].map((value) => ({ value, label: value }))}
          value={model}
          onValueChange={setModel}
        />
        <SearchField aria-label="搜索" value={query} onValueChange={setQuery} />
      </Editor>
    );
  }
  const model = () => screen.getByRole('combobox', { name: '模型' });
  const search = () => screen.getByRole<HTMLInputElement>('searchbox', { name: '搜索' });
  // 返回 false 表示默认行为已经拦下，浏览器不会提交表单。
  const enter = (input: HTMLElement) => fireEvent.keyDown(input, { key: 'Enter' });
  const type = async (value: string) => {
    fireEvent.keyDown(model(), { key: 'ArrowDown' });
    await screen.findByRole('listbox');
    fireEvent.change(model(), { target: { value } });
  };

  it('组合框收起时和没有匹配项时，回车不提交表单', async () => {
    renderPage(<Page />);
    expect(enter(model())).toBe(false);
    await type('没有这个');
    expect(await screen.findByText('没有匹配项')).toBeTruthy();
    expect(enter(model())).toBe(false);
  });

  it('回车仍然选中高亮的一项，选中后再按也不提交', async () => {
    renderPage(<Page />);
    await type('bet');
    const option = await screen.findByRole('option', { name: 'beta' });
    await waitFor(() => expect(model().getAttribute('aria-activedescendant')).toBe(option.id));
    enter(model());
    await waitFor(() => expect(screen.getByText('beta', { selector: 'output' })).toBeTruthy());
    expect(enter(model())).toBe(false);
  });

  it('回车可以添加列表里没有的内容；输入法选词时不算', async () => {
    renderPage(<Page customHint="使用输入的名称" />);
    await type('gamma');
    const option = await screen.findByRole('option', { name: /gamma/ });
    await waitFor(() => expect(model().getAttribute('aria-activedescendant')).toBe(option.id));
    fireEvent.keyDown(model(), { key: 'Enter', keyCode: 229, isComposing: true });
    expect(screen.queryByText('gamma', { selector: 'output' })).toBeNull();
    enter(model());
    await waitFor(() => expect(screen.getByText('gamma', { selector: 'output' })).toBeTruthy());
  });

  it('搜索框回车不提交表单', () => {
    renderPage(<Page />);
    fireEvent.change(search(), { target: { value: 'gpt' } });
    expect(enter(search())).toBe(false);
    expect(search().value).toBe('gpt');
  });

  it('搜索框按 Esc 先清空，再按一次才关闭抽屉；输入法选词时不清空', async () => {
    const onClose = vi.fn();
    renderPage(<Page onClose={onClose} />);
    fireEvent.change(search(), { target: { value: 'gpt' } });
    fireEvent.keyDown(search(), { key: 'Escape', isComposing: true });
    expect(search().value).toBe('gpt');
    fireEvent.keyDown(search(), { key: 'Escape' });
    expect(search().value).toBe('');
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.keyDown(search(), { key: 'Escape' });
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
  });
});

describe('表单', () => {
  it('标签旁边有小操作时，标签仍然属于输入框', () => {
    const onAction = vi.fn();
    renderPage(
      <Field label="正文" action={<Button onClick={onAction}>恢复</Button>}>
        <Input defaultValue="内容" />
      </Field>,
    );
    expect(screen.getByRole<HTMLInputElement>('textbox', { name: '正文' }).value).toBe('内容');
    fireEvent.click(screen.getByText('正文'));
    expect(onAction).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: '恢复' }));
    expect(onAction).toHaveBeenCalledOnce();
  });

  it('少用的设置收起后再展开，填过的内容还在', async () => {
    function Page() {
      const [value, setValue] = useState('');
      return (
        <FormSection title="高级设置">
          <Input aria-label="备注" value={value} onChange={(event) => setValue(event.target.value)} />
        </FormSection>
      );
    }
    renderPage(<Page />);
    expect(screen.queryByRole('textbox')).toBeNull();
    const toggle = screen.getByRole('button', { name: '高级设置' });
    fireEvent.click(toggle);
    fireEvent.change(await screen.findByRole('textbox', { name: '备注' }), { target: { value: '保留' } });
    fireEvent.click(toggle);
    await waitFor(() => expect(screen.queryByRole('textbox')).toBeNull());
    fireEvent.click(toggle);
    expect((await screen.findByRole<HTMLInputElement>('textbox', { name: '备注' })).value).toBe('保留');
  });

  const options = (count: number) =>
    Array.from({ length: count }, (_, index) => ({ value: `v${index + 1}`, label: `选项 ${index + 1}` }));
  function Picker({ count, tiles }: { count: number; tiles?: boolean }) {
    const [value, setValue] = useState('v1');
    return (
      <>
        <output>{value}</output>
        <Choice label="选择" value={value} onChange={setValue} options={options(count)} tiles={tiles} />
      </>
    );
  }

  it('平铺的选项标出当前选中的一个', () => {
    renderPage(<Picker count={2} tiles />);
    fireEvent.click(screen.getByRole('button', { name: '选项 2' }));
    expect(screen.getByRole('status').textContent).toBe('v2');
    expect(
      screen.getAllByRole('button').filter((item) => item.getAttribute('aria-pressed') === 'true'),
    ).toEqual([screen.getByRole('button', { name: '选项 2' })]);
  });

  it('选项不多时用下拉框，多到要找时可以搜索', async () => {
    const small = renderPage(<Picker count={5} />);
    await chooseOption('选择', '选项 3');
    await waitFor(() => expect(screen.getByRole('status').textContent).toBe('v3'));
    small.unmount();
    renderPage(<Picker count={30} />);
    const box = screen.getByRole('combobox', { name: '选择' });
    fireEvent.click(screen.getByRole('button', { name: '展开选项' }));
    await screen.findByRole('option', { name: '选项 27' });
    fireEvent.change(box, { target: { value: '选项 27' } });
    await waitFor(() => expect(screen.getAllByRole('option')).toHaveLength(1));
    expect(screen.getByRole('option', { name: '选项 27' })).toBeTruthy();
  });
});
