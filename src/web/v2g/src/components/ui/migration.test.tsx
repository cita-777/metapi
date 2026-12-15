// @vitest-environment jsdom
import { act, useState, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { MotionGlobalConfig } from 'motion/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Button } from './button';
import { Combobox, ComboboxRoot, ComboboxTrigger } from './combobox';
import { FilePicker } from '../shared/FilePicker';
import { Choice } from '../shared/ManagementUi';
import { DateTimePicker, DateTimeRange, normalizeLocalDateInput } from '../shared/DateTimeRange';
import { SearchField, Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from './controls';
import {
  AlertDialog, AlertDialogCancel, AlertDialogContent, AlertDialogTitle,
  ConfirmationPopover, ConfirmationPopoverContent, ConfirmationPopoverTrigger,
  Dialog, DialogContent, DialogTitle,
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger,
  Sheet, SheetBody, SheetContent, SheetDescription, SheetHeader, SheetTitle,
} from './overlays';
import { Notifications, toast } from './toast';
import { I18nProvider, useI18n } from '../../i18n';

declare const jsdom: { window: Window };

// 内核在模块初始化时检测 CSS 特性；jsdom 尚未实现 CSS.supports。
vi.hoisted(() => vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value }));

let host: HTMLDivElement;
let root: Root;
const previousActEnvironment = (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT;

beforeEach(() => {
  vi.stubGlobal('localStorage', jsdom.window.localStorage);
  localStorage.setItem('app_language', 'zh');
  MotionGlobalConfig.skipAnimations = true;
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.stubGlobal('CSS', { supports: () => false, escape: (value: string) => value });
  // jsdom 尚未实现 ResizeObserver、matchMedia、Web Animations API 与 SVGGeometryElement。
  vi.stubGlobal('SVGGeometryElement', window.SVGElement);
  if (!Element.prototype.animate) {
    Element.prototype.animate = (() => {
      const anim = {
        finished: Promise.resolve(),
        cancel() {},
        finish() {},
        pause() {},
        play() {},
        addEventListener() {},
        removeEventListener() {},
        onfinish: null as (() => void) | null,
      };
      queueMicrotask(() => anim.onfinish?.());
      return anim;
    }) as unknown as typeof Element.prototype.animate;
  }
  if (!Element.prototype.getAnimations) {
    Element.prototype.getAnimations = () => [];
  }
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    unobserve() {}
    disconnect() {}
  });
  vi.stubGlobal('matchMedia', (query: string) => ({
    matches: false,
    media: query, onchange: null,
    addListener() {}, removeListener() {}, addEventListener() {}, removeEventListener() {},
    dispatchEvent: () => true,
  }));
  host = document.createElement('div');
  document.body.appendChild(host);
  root = createRoot(host);
});

afterEach(async () => {
  await act(async () => root.unmount());
  MotionGlobalConfig.skipAnimations = false;
  host.remove();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  (globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = previousActEnvironment;
});

async function render(node: ReactNode) {
  await act(async () => root.render(<I18nProvider>{node}</I18nProvider>));
}

function control(name: string, scope: ParentNode = document.body): HTMLElement {
  const element = Array.from(scope.querySelectorAll<HTMLElement>('button, [role="button"], [role="combobox"], [role="menuitem"], [role="option"], a'))
    .find((item) => (item.getAttribute('aria-label') ?? item.textContent)?.trim() === name);
  expect(element, `找不到控件：${name}`).toBeTruthy();
  return element!;
}

async function click(element: HTMLElement) {
  await act(async () => element.click());
}

async function key(element: HTMLElement, value: string) {
  await act(async () => {
    element.dispatchEvent(new KeyboardEvent('keydown', { key: value, bubbles: true, cancelable: true }));
    element.dispatchEvent(new KeyboardEvent('keyup', { key: value, bubbles: true, cancelable: true }));
  });
}

async function input(element: HTMLInputElement, value: string) {
  await act(async () => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(element, value);
    element.dispatchEvent(new Event('input', { bubbles: true }));
  });
}

describe('Base UI 组件适配后的用户行为', () => {
  it('Combobox 默认展开名称随语言切换，调用方名称可覆盖', async () => {
    function Harness() {
      const { toggleLanguage } = useI18n();
      return <><Button onClick={toggleLanguage}>toggle</Button>
        <ComboboxRoot><ComboboxTrigger /></ComboboxRoot>
        <ComboboxRoot><ComboboxTrigger aria-label="Custom options" /></ComboboxRoot></>;
    }
    await render(<Harness />);
    for (const label of ['展开选项', 'Expand options', '展开选项']) {
      expect(control(label)).toBeTruthy();
      expect(control('Custom options')).toBeTruthy();
      expect(document.querySelector('[aria-label="Open"]')).toBeNull();
      await click(control('toggle'));
    }
  });

  it('表单中的普通按钮不提交，显式提交和外置提交按钮各只提交一次', async () => {
    const onSubmit = vi.fn((event: React.FormEvent) => event.preventDefault());
    await render(<>
      <form id="resource-editor" onSubmit={onSubmit}>
        <Button>检查连接</Button>
        <Button variant="secondary">取消</Button>
        <Button type="submit">保存</Button>
        <Button type="submit" loading>保存中</Button>
      </form>
      <Button type="submit" form="resource-editor">抽屉保存</Button>
    </>);
    await click(control('检查连接'));
    await click(control('取消'));
    await click(control('保存中'));
    expect(onSubmit).not.toHaveBeenCalled();
    await click(control('保存'));
    expect(onSubmit).toHaveBeenCalledTimes(1);
    await click(control('抽屉保存'));
    expect(onSubmit).toHaveBeenCalledTimes(2);
  });

  it('asChild 链接保留链接语义，次级按钮保留原生 button 语义并响应点击', async () => {
    const onAction = vi.fn();
    await render(<>
      <Button asChild><a href="#/models">查看模型</a></Button>
      <Button variant="secondary" onClick={onAction}>模拟探测</Button>
    </>);
    const link = control('查看模型');
    expect(link.tagName).toBe('A');
    expect(link.getAttribute('href')).toBe('#/models');
    expect(link.querySelector('button')).toBeNull();
    const action = control('模拟探测');
    expect(action.tagName).toBe('BUTTON');
    await click(action);
    expect(onAction).toHaveBeenCalledTimes(1);
  });

  it('确认弹层取消只关闭一次，Escape 恢复到触发按钮', async () => {
    const onCancel = vi.fn();
    const onConfirm = vi.fn();
    const errors = vi.spyOn(console, 'error');
    await render(<ConfirmationPopover>
      <ConfirmationPopoverTrigger asChild><Button variant="secondary">重置数据</Button></ConfirmationPopoverTrigger>
      <ConfirmationPopoverContent title="重置演示数据" onCancel={onCancel} onConfirm={onConfirm} />
    </ConfirmationPopover>);
    const trigger = control('重置数据');
    await act(async () => trigger.focus());
    await click(trigger);
    await click(control('取消'));
    expect(onCancel).toHaveBeenCalledTimes(1);
    expect(onConfirm).not.toHaveBeenCalled();
    await click(trigger);
    await key(control('取消'), 'Escape');
    await vi.waitFor(async () => {
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 25));
      });
      expect(document.querySelector('[role="dialog"]')).toBeNull();
    });
    expect(document.activeElement).toBe(trigger);
    expect(errors.mock.calls).toEqual([]);
  });

  it('AlertDialog 取消按钮保留原生按钮语义且无控制台错误', async () => {
    const errors = vi.spyOn(console, 'error');
    const onOpenChange = vi.fn();
    await render(<AlertDialog defaultOpen onOpenChange={onOpenChange}>
      <AlertDialogContent><AlertDialogTitle>放弃修改</AlertDialogTitle><AlertDialogCancel>继续编辑</AlertDialogCancel></AlertDialogContent>
    </AlertDialog>);
    const cancelBtn = control('继续编辑');
    expect(cancelBtn.tagName).toBe('BUTTON');
    await click(cancelBtn);
    expect(onOpenChange).toHaveBeenCalledTimes(1);
    expect(onOpenChange.mock.calls[0]![0]).toBe(false);
    expect(errors.mock.calls).toEqual([]);
  });

  it('Select 在首次打开前显示标签，选择后提交值并更新标签', async () => {
    const onChange = vi.fn();
    function Harness() {
      const [value, setValue] = useState('channels');
      return <Select value={value} onValueChange={(next) => { setValue(next); onChange(next); }}>
        <SelectTrigger aria-label="路由排序"><SelectValue /></SelectTrigger>
        <SelectContent>
          <SelectItem value="channels">按通道数</SelectItem>
          <SelectItem value="name">按路由名称</SelectItem>
        </SelectContent>
      </Select>;
    }
    await render(<Harness />);
    const trigger = control('路由排序');
    expect(trigger.textContent).toBe('按通道数');
    await click(trigger);
    await click(control('按路由名称'));
    expect(onChange).toHaveBeenCalledTimes(1);
    expect(onChange).toHaveBeenCalledWith('name');
    expect(trigger.textContent).toBe('按路由名称');
  });

  it('清除搜索后焦点回到输入框，能够继续输入新的条件', async () => {
    function Harness() {
      const [query, setQuery] = useState('旧条件');
      return <SearchField aria-label="筛选连接" value={query} onValueChange={setQuery} />;
    }
    await render(<Harness />);
    const field = document.querySelector<HTMLInputElement>('input[aria-label="筛选连接"]')!;
    const clear = control('清除搜索');
    await act(async () => clear.focus());
    await click(clear);
    expect(field.value).toBe('');
    expect(document.activeElement).toBe(field);
    await input(field, '新条件');
    expect(field.value).toBe('新条件');
  });

  it('Dialog 内菜单执行一次后保留对话框，Escape 只关闭当前层', async () => {
    const onSelect = vi.fn();
    const onOpenChange = vi.fn();
    await render(<Dialog defaultOpen onOpenChange={onOpenChange}>
      <DialogContent><DialogTitle>连接详情</DialogTitle>
        <DropdownMenu>
          <DropdownMenuTrigger asChild><Button variant="secondary">更多操作</Button></DropdownMenuTrigger>
          <DropdownMenuContent><DropdownMenuItem onSelect={onSelect}>复制配置</DropdownMenuItem></DropdownMenuContent>
        </DropdownMenu>
      </DialogContent>
    </Dialog>);
    await click(control('更多操作'));
    await click(control('复制配置'));
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(document.querySelector('[role="dialog"]')).not.toBeNull();
    await click(control('更多操作'));
    await key(control('复制配置'), 'Escape');
    expect(control('更多操作').getAttribute('aria-expanded')).toBe('false');
    expect(onOpenChange).not.toHaveBeenCalled();
    await key(control('更多操作'), 'Escape');
    expect(onOpenChange.mock.calls[0]![0]).toBe(false);
  });

  it('Combobox 搜索后能选择模型，再次展开仍可选择其他模型', async () => {
    const changes = vi.fn();
    const options = [{ value: 'model-a', label: '模型 Alpha' }, { value: 'model-b', label: '模型 Beta' }];
    function Harness() {
      const [value, setValue] = useState('model-a');
      return <Combobox aria-label="目标模型" options={options} value={value} onValueChange={(next) => { setValue(next); changes(next); }} />;
    }
    await render(<Harness />);
    const field = document.querySelector<HTMLInputElement>('input[role="combobox"]')!;
    await act(async () => field.focus());
    await click(control('展开选项'));
    await input(field, 'Beta');
    await click(control('模型 Beta'));
    expect(changes).toHaveBeenCalledTimes(1);
    expect(changes).toHaveBeenCalledWith('model-b');
    await click(control('展开选项'));
    expect(control('模型 Alpha')).toBeTruthy();
  });

  it('外部重置选择后 Combobox 不继续显示旧模型或查询', async () => {
    const options = [{ value: 'model-a', label: '模型 Alpha' }, { value: 'model-b', label: '模型 Beta' }];
    function Harness() {
      const [value, setValue] = useState('model-a');
      return <>
        <Combobox aria-label="目标模型" options={options} value={value} onValueChange={setValue} />
        <Button onClick={() => setValue('model-a')}>恢复默认模型</Button>
      </>;
    }
    await render(<Harness />);
    const field = document.querySelector<HTMLInputElement>('input[role="combobox"]')!;
    await click(control('展开选项'));
    await input(field, 'Beta');
    await click(control('模型 Beta'));
    await click(control('恢复默认模型'));
    expect(field.value || field.placeholder).toBe('模型 Alpha');
  });

  it('受控 Drawer 保留可访问名称，内部选择器逐层关闭并恢复触发焦点', async () => {
    function Harness() {
      const [open, setOpen] = useState(false);
      return <>
        <Button onClick={() => setOpen(true)}>编辑站点</Button>
        <Sheet open={open} onOpenChange={setOpen}>
          <SheetContent closeLabel="关闭站点编辑">
            <SheetHeader><SheetTitle>站点设置</SheetTitle><SheetDescription>修改本地演示配置</SheetDescription></SheetHeader>
            <SheetBody>
              <Select defaultValue="all">
                <SelectTrigger aria-label="站点类型"><SelectValue /></SelectTrigger>
                <SelectContent><SelectItem value="all">全部类型</SelectItem><SelectItem value="newapi">New API</SelectItem></SelectContent>
              </Select>
            </SheetBody>
          </SheetContent>
        </Sheet>
      </>;
    }
    await render(<Harness />);
    const opener = control('编辑站点');
    await act(async () => opener.focus());
    await click(opener);
    const drawer = document.querySelector<HTMLElement>('[role="dialog"]')!;
    expect(document.getElementById(drawer.getAttribute('aria-labelledby')!)?.textContent).toBe('站点设置');
    expect(document.getElementById(drawer.getAttribute('aria-describedby')!)?.textContent).toBe('修改本地演示配置');
    // 官方焦点管理会在弹层完成布局后排队聚焦，等待该帧再验证可见行为。
    await act(async () => {
      await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
    });
    expect(drawer.contains(document.activeElement)).toBe(true);
    await click(control('站点类型'));
    await key(control('New API'), 'Escape');
    expect(control('站点类型').getAttribute('aria-expanded')).toBe('false');
    expect(document.querySelector('[role="dialog"]')).toBe(drawer);
    await key(control('站点类型'), 'Escape');
    await vi.waitFor(async () => {
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 25));
      });
      expect(document.querySelector('[role="dialog"]')).toBeNull();
    });
    expect(document.activeElement).toBe(opener);
    await click(opener);
    await click(control('关闭站点编辑'));
    await vi.waitFor(async () => {
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 25));
      });
      expect(document.querySelector('[role="dialog"]')).toBeNull();
    });
  });

  it('官方 Toast 显示调用结果并可以关闭', async () => {
    await render(<Notifications><Button onClick={() => toast.success('演示配置已保存')}>保存配置</Button></Notifications>);
    await click(control('保存配置'));
    expect(document.body.textContent).toContain('演示配置已保存');
    await click(control('关闭'));
    await vi.waitFor(() => expect(document.body.textContent).not.toContain('演示配置已保存'));
  });
});

describe('统一筛选组件', () => {
  it('长列表允许搜索全部 470 项，键盘提交受控值，关闭重开清除旧查询', async () => {
    const changes = vi.fn();
    const options = Array.from({ length: 470 }, (_, index) => ({ value: String(index), label: `route-${index}`, translate: false }));
    function Harness() {
      const [value, setValue] = useState('0');
      return <Choice label="指定通道" options={options} value={value} onChange={(next) => { setValue(next); changes(next); }} />;
    }
    await render(<Harness />);
    const field = document.querySelector<HTMLInputElement>('input[role="combobox"]')!;
    await click(control('展开选项'));
    expect(document.querySelectorAll('[role="option"]').length).toBe(470);
    expect(document.querySelector('[role="option"][aria-selected="true"]')?.textContent).toBe('route-0');
    await input(field, 'route-469');
    expect(document.querySelectorAll('[role="option"]').length).toBe(1);
    await key(field, 'ArrowDown');
    await key(field, 'Enter');
    expect(changes).toHaveBeenLastCalledWith('469');
    await click(control('展开选项'));
    expect(document.querySelectorAll('[role="option"]').length).toBe(470);
    expect(document.querySelector('[role="option"][aria-selected="true"]')?.textContent).toBe('route-469');
  }, 15_000);

  it('短选项保持选择器，长选项翻译系统标签并保留用户名称', async () => {
    localStorage.setItem('app_language', 'en');
    const options = [{ value: 'all', label: '全部站点' }, ...Array.from({ length: 16 }, (_, i) => ({ value: String(i), label: `自定义站点${i}`, translate: false }))];
    await render(<Choice label="站点" options={options} value="all" onChange={() => {}} />);
    const field = document.querySelector<HTMLInputElement>('input[role="combobox"]')!;
    expect(field.placeholder).toBe('All sites');
    await click(control('Expand options'));
    await input(field, '自定义站点15');
    expect(control('自定义站点15')).toBeTruthy();
    await key(field, 'Escape');
    await render(<Choice label="站点" options={options.slice(0, 2)} value="all" onChange={() => {}} />);
    expect(document.querySelector('input[role="combobox"]')).toBeNull();
    expect(document.querySelector('[data-slot="choice-trigger"]')).toBeTruthy();
  });

  it('文件选择通过共享按钮触发，保留原回调、可见文件名和禁用状态', async () => {
    const changed = vi.fn();
    await render(<FilePicker label="选择文件" onChange={changed}><span>example.json · 94 B</span></FilePicker>);
    const field = document.querySelector<HTMLInputElement>('input[type="file"]')!;
    const open = vi.spyOn(field, 'click');
    expect(field.hidden).toBe(true);
    expect(document.body.textContent).toContain('example.json · 94 B');
    await click(control('选择文件'));
    expect(open).toHaveBeenCalledTimes(1);
    await act(async () => field.dispatchEvent(new Event('change', { bubbles: true })));
    expect(changed).toHaveBeenCalledTimes(1);
    await render(<FilePicker label="选择文件" disabled onChange={changed} />);
    await click(control('选择文件'));
    expect(open).toHaveBeenCalledTimes(1);
  });

  it('日期输入只在应用合法本地值时提交，清除与外部重置保持受控', async () => {
    const changes = vi.fn();
    function Harness() {
      const [value, setValue] = useState('2026-12-09');
      return <><DateTimePicker label="日志日期" value={value} onChange={(next) => { setValue(next); changes(next); }} />
        <Button onClick={() => setValue('2026-12-10')}>外部重置</Button></>;
    }
    await render(<Harness />);
    const trigger = control('日志日期');
    await click(trigger);
    const field = document.querySelector<HTMLInputElement>('input[aria-label="日志日期"]')!;
    expect(field.type).toBe('text');
    expect(field.placeholder).toBe('YYYY-MM-DD');
    await input(field, '2026-02-30');
    await click(control('应用'));
    expect(changes).not.toHaveBeenCalled();
    expect(document.querySelector('[role="alert"]')).toBeTruthy();
    await input(field, '2026-12-31');
    await key(field, 'Enter');
    expect(changes).toHaveBeenLastCalledWith('2026-12-31');
    await click(control('外部重置'));
    await click(trigger);
    expect(document.querySelector<HTMLInputElement>('input[aria-label="日志日期"]')!.value).toBe('2026-12-10');
    await click(control('清除'));
    expect(changes).toHaveBeenLastCalledWith('');
  });

  it('日期范围使用分钟精度本地值，闰日、非法时刻和输入法回车不改变查询', async () => {
    expect(normalizeLocalDateInput('2024-02-29', 'date')).toBe('2024-02-29');
    expect(normalizeLocalDateInput('2026-02-29', 'date')).toBeNull();
    expect(normalizeLocalDateInput('2026-12-09 25:10', 'datetime')).toBeNull();
    expect(normalizeLocalDateInput('2026-12-09 08:15', 'datetime')).toBe('2026-12-09T08:15');
    expect(normalizeLocalDateInput('2026-03-08 02:30', 'datetime')).toBe('2026-03-08T02:30');
    const changes = vi.fn();
    await render(<DateTimeRange from="" to="" onFromChange={changes} onToChange={changes} />);
    await click(control('起始时间'));
    const field = document.querySelector<HTMLInputElement>('input[aria-label="起始时间"]')!;
    await input(field, '2026-12-09 08:15');
    await act(async () => field.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', isComposing: true, bubbles: true })));
    expect(changes).not.toHaveBeenCalled();
    await click(control('应用'));
    expect(changes).toHaveBeenLastCalledWith('2026-12-09T08:15');
  });
});
