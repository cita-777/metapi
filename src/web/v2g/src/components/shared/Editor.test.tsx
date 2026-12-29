// @vitest-environment jsdom
import { keyError } from '@/testing/keyRpc';
import { useEffect, useState } from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { Input, SearchField } from '@/components/ui/controls';
import { KeyEditor } from '@/pages/management/KeyEditor';
import { chooseOption, renderPage, server, setupPageTests } from '@/testing/page';
import { downstreamKey } from '@/testing/records';
import { Drawers } from './Drawers';
import { DockProvider } from './dock';
import { Choice, Editor, Field, FormSection, GuardedLink } from './ManagementUi';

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
    expect(dialog.getByText('更改还没保存')).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.click(dialog.getByRole('button', { name: '继续编辑' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(name().value).toBe('新的');
    fireEvent.click(screen.getByRole('button', { name: '关闭连接' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '不保存' }));
    expect(onClose).toHaveBeenCalledOnce();
  });

  it.each(['确认保存', '标题框按回车'])('在第二层%s时，返回第一层指出没填的必填项，填好后可以提交', async (how) => {
    const onSave = vi.fn();
    const onClose = vi.fn();
    const invalid = vi.fn();
    function Nested() {
      const [title, setTitle] = useState('主力');
      const [value, setValue] = useState('原来的');
      const [inside, setInside] = useState(false);
      return (
        <Editor
          title="连接"
          name={{ label: '连接名称', value: title, onChange: setTitle }}
          draft={{ title, value }}
          onClose={onClose}
          onSave={onSave}
          inner={inside ? { content: '连接模型', onBack: () => setInside(false) } : null}
        >
          <Input
            aria-label="凭据"
            required
            value={value}
            onChange={(event) => setValue(event.target.value)}
            onInvalid={inside ? undefined : invalid}
          />
          <Button type="button" onClick={() => setInside(true)}>查看模型</Button>
        </Editor>
      );
    }
    renderPage(<Nested />);
    const enterTitle = () => fireEvent.keyDown(screen.getByRole('textbox', { name: '连接名称' }), { key: 'Enter' });
    fireEvent.change(screen.getByRole('textbox', { name: '凭据' }), { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: '查看模型' }));
    expect(screen.queryByRole('textbox', { name: '凭据' })).toBeNull();
    if (how === '确认保存') {
      fireEvent.click(screen.getByRole('button', { name: '关闭连接' }));
      fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '保存' }));
    } else enterTitle();
    const field = await screen.findByRole<HTMLInputElement>('textbox', { name: '凭据' });
    expect(invalid).toHaveBeenCalled();
    expect(field.validity.valueMissing).toBe(true);
    expect(screen.queryByText('连接模型')).toBeNull();
    expect(onClose).not.toHaveBeenCalled();
    expect(onSave).not.toHaveBeenCalled();
    fireEvent.change(field, { target: { value: '填好了' } });
    if (how === '确认保存') fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
    else {
      fireEvent.click(screen.getByRole('button', { name: '查看模型' }));
      enterTitle();
    }
    expect(onSave).toHaveBeenCalledOnce();
  });

  it('改回原样后不再确认', async () => {
    const onClose = vi.fn();
    renderPage(<Page onClose={onClose} />);
    fireEvent.change(name(), { target: { value: '新的' } });
    fireEvent.change(name(), { target: { value: '原来的' } });
    pressEscape();
    await waitFor(() => expect(onClose).toHaveBeenCalledOnce());
  });

  it('区分离开时的保存和随后直接保存，不依赖确认按钮的焦点', async () => {
    const onSave = vi.fn();
    renderPage(<Page onSave={onSave} />);
    fireEvent.change(name(), { target: { value: '新的' } });
    pressEscape();
    const confirm = within(await screen.findByRole('alertdialog')).getByRole('button', { name: '保存' });
    confirm.blur();
    fireEvent.click(confirm);
    expect(onSave).toHaveBeenCalledExactlyOnceWith({ leaving: true });
    fireEvent.click(screen.getByRole('button', { name: '保存更改' }));
    expect(onSave).toHaveBeenLastCalledWith({ leaving: false });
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

  it('面板外的链接直接跳转', () => {
    const page = renderPage(<GuardedLink to="/logs">使用日志</GuardedLink>);
    fireEvent.click(screen.getByRole('link', { name: '使用日志' }));
    expect(page.address()).toBe('/logs');
  });

  it('带修饰键、中键或新窗口的链接仍由浏览器处理', () => {
    function Links() {
      const [value, setValue] = useState('');
      return (
        <Editor title="连接" draft={value} onClose={() => {}}>
          <Input aria-label="名称" value={value} onChange={(event) => setValue(event.target.value)} />
          <GuardedLink to="#help">帮助</GuardedLink>
          <GuardedLink to="#help" target="_blank">另开窗口</GuardedLink>
        </Editor>
      );
    }
    const page = renderPage(<Links />);
    fireEvent.change(name(), { target: { value: '新的' } });
    const link = screen.getByRole('link', { name: '帮助' });
    for (const mod of [{ ctrlKey: true }, { metaKey: true }, { shiftKey: true }, { altKey: true }, { button: 1 }]) {
      expect(fireEvent.click(link, mod)).toBe(true);
    }
    expect(fireEvent.click(screen.getByRole('link', { name: '另开窗口' }))).toBe(true);
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(page.address()).toBe('/');
  });

  it('保存中草稿被清空，保存完成后仍打开选好的下一条记录', async () => {
    function Records() {
      const [current, setCurrent] = useState(1);
      const [value, setValue] = useState('原来的');
      const [stage, setStage] = useState<'editing' | 'saving' | 'saved'>('editing');
      const saving = stage === 'saving';
      // 保存期间暂时不传草稿，提交结束后再关闭编辑器。
      useEffect(() => {
        if (stage === 'saved') setCurrent(0);
      }, [stage]);
      return (
        <>
          {[1, 2].map((id) => (
            <button key={id} data-record="连接" aria-current={current === id || undefined} onClick={() => setCurrent(id)}>
              记录 {id}
            </button>
          ))}
          <Drawers>
            {current === 1 && (
              <Editor
                title="连接一"
                draft={saving ? undefined : { value }}
                saving={saving}
                onClose={() => setCurrent(0)}
                onSave={() => setStage('saving')}
              >
                <Input aria-label="名称" value={value} onChange={(event) => setValue(event.target.value)} />
                {saving && <Button onClick={() => setStage('saved')}>完成保存</Button>}
              </Editor>
            )}
            {current === 2 && <Editor title="连接二" onClose={() => setCurrent(0)} />}
          </Drawers>
        </>
      );
    }
    renderPage(<Records />);
    fireEvent.change(name(), { target: { value: '新的' } });
    fireEvent.click(screen.getByRole('button', { name: '下一条' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '保存' }));
    expect(screen.queryByRole('dialog', { name: '连接二' })).toBeNull();
    fireEvent.click(await screen.findByRole('button', { name: '完成保存' }));
    expect(await screen.findByRole('dialog', { name: '连接二' })).toBeTruthy();
  });

  it('点回正在编辑的记录不询问离开，随后点同一行的开关仍需确认', async () => {
    const onClose = vi.fn();
    const toggle = vi.fn();
    renderPage(
      <DockProvider>
        <button data-record="连接" aria-current="true"><span>当前连接</span></button>
        <button role="switch" aria-checked="false" onClick={toggle}>启用连接</button>
        <Page onClose={onClose} />
      </DockProvider>,
    );
    fireEvent.change(name(), { target: { value: '新的' } });
    // jsdom 没有命中测试，模拟指针落在透明挡板下的控件上。
    const shield = document.querySelector('[data-slot="sheet-portal"] > div[aria-hidden="true"]:not([role])')!;
    let under = screen.getByText('当前连接');
    Object.defineProperty(document, 'elementsFromPoint', { configurable: true, value: () => [shield, under] });
    try {
      fireEvent.click(shield);
      expect(screen.queryByRole('alertdialog')).toBeNull();
      expect(name().value).toBe('新的');
      under = screen.getByText('启用连接');
      fireEvent.click(shield);
      const dialog = within(await screen.findByRole('alertdialog'));
      expect(toggle).not.toHaveBeenCalled();
      fireEvent.click(dialog.getByRole('button', { name: '不保存' }));
      expect(toggle).toHaveBeenCalledOnce();
      expect(onClose).toHaveBeenCalledOnce();
    } finally {
      Reflect.deleteProperty(document, 'elementsFromPoint');
    }
  });

  it('失败原因和进度都写出来；只查看时没有保存按钮', () => {
    renderPage(<Editor title="详情" onClose={() => {}} error="名称重复" notice="还差一步" />);
    expect(screen.getByRole('alert').textContent).toBe('名称重复');
    expect(screen.getByText('还差一步')).toBeTruthy();
    expect(screen.queryByRole('button', { name: '保存更改' })).toBeNull();
    expect(screen.getByRole('button', { name: '关闭详情' })).toBeTruthy();
  });
});

describe('密钥编辑器里的日志跳转', () => {
  const path = '/downstream-keys?edit=3';
  async function open() {
    server.on({
      'GET /api/trpc/downstreamKeys.trend': {
        id: 3, range: '24h', timeZone: 'UTC', bucketSeconds: 3600, usageUnavailable: false,
        buckets: [{
          startUtc: new Date().toISOString(), totalRequests: 8, successRequests: 6,
          failedRequests: 2, successRate: 75, totalTokens: 900, totalCost: 1.5, unknownTokensRequests: 0, unknownCostRequests: 0,
        }],
      },
      'POST /api/trpc/downstreamKeys.edit': downstreamKey({ id: 3 }),
    });
    function Keys() {
      const [editing, setEditing] = useState(true);
      return (
        <Drawers>
          {editing && (
            <KeyEditor value={downstreamKey({ id: 3 })} onClose={() => setEditing(false)} onKeySaved={() => {}} />
          )}
        </Drawers>
      );
    }
    const page = renderPage(<Keys />, { path });
    await screen.findByRole('button', { name: /8 次请求/ });
    return page;
  }

  const entries = [
    { name: '使用日志', get: () => screen.getByRole('link', { name: '使用日志' }), expected: /^\/logs\?keyId=3$/ },
    { name: '时段灯柱', get: () => screen.getByRole('button', { name: /8 次请求/ }), expected: /^\/logs\?keyId=3&from=.+&to=.+$/ },
  ];

  it.each(entries)('没改动时点$name直接跳转', async ({ get, expected }) => {
    const page = await open();
    fireEvent.click(get());
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(page.address()).toMatch(expected);
  });

  it.each(entries)('改过密钥后点$name先确认，再前往对应日志', async ({ name, get, expected }) => {
    const page = await open();
    fireEvent.change(screen.getByRole('textbox', { name: '密钥名称' }), { target: { value: '新名称' } });
    fireEvent.click(get());
    expect(page.address()).toBe(path);
    const dialog = within(await screen.findByRole('alertdialog'));
    const save = name === '时段灯柱';
    fireEvent.click(dialog.getByRole('button', { name: save ? '保存' : '不保存' }));
    await vi.waitFor(() => expect(page.address()).toMatch(expected));
    expect(server.writes()).toEqual(save ? ['POST /api/trpc/downstreamKeys.edit'] : []);
  });

  it('保存失败后不会在下次关闭面板时跳到之前选择的日志', async () => {
    const page = await open();
    server.on({ 'POST /api/trpc/downstreamKeys.edit': keyError(409, '密钥名称已存在') });
    fireEvent.change(screen.getByRole('textbox', { name: '密钥名称' }), { target: { value: '重名' } });
    fireEvent.click(screen.getByRole('link', { name: '使用日志' }));
    fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: '保存' }));
    expect((await screen.findByRole('alert')).textContent).toContain('密钥名称已存在');
    fireEvent.click(screen.getByRole('button', { name: '取消' }));
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(page.address()).toBe(path);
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
