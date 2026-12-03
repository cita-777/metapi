import { describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance } from 'react-test-renderer';
import ModernSelect from './ModernSelect.js';

function collectText(node: ReturnType<typeof create>['root']): string {
  return node.findAll(() => true)
    .flatMap((instance) => instance.children)
    .filter((child): child is string => typeof child === 'string')
    .join('');
}

function collectInstanceText(node: ReactTestInstance): string {
  const children = node.children || [];
  return children.map((child) => {
    if (typeof child === 'string') return child;
    return collectInstanceText(child);
  }).join('');
}

describe('ModernSelect', () => {
  it('preserves the field name and selects with the keyboard while skipping disabled options', async () => {
    const onChange = vi.fn();
    const focus = vi.fn();
    const root = create(
      <ModernSelect
        id="release-channel"
        aria-label="更新通道"
        aria-describedby="release-channel-help"
        value="stable"
        onChange={onChange}
        options={[
          { value: 'stable', label: '正式版' },
          { value: 'unavailable', label: '不可用', disabled: true },
          { value: 'development', label: '开发版' },
        ]}
      />,
      { createNodeMock: (element) => element.props.role === 'combobox' ? { focus } : null },
    );
    try {
      const trigger = root.root.findByProps({ role: 'combobox' });
      expect(trigger.props.id).toBe('release-channel');
      expect(trigger.props['aria-label']).toBe('更新通道');
      expect(trigger.props['aria-describedby']).toBe('release-channel-help');
      expect(trigger.props['aria-controls']).toBe(root.root.findByProps({ role: 'listbox' }).props.id);
      const press = async (key: string) => {
        await act(async () => { trigger.props.onKeyDown({ key, target: { tagName: 'BUTTON' }, preventDefault: vi.fn() }); });
      };
      await press('ArrowDown');
      expect(trigger.props['aria-expanded']).toBe(true);
      await press('ArrowDown');
      const development = root.root.findAllByProps({ role: 'option' })[2];
      expect(trigger.props['aria-activedescendant']).toBe(development.props.id);
      expect(onChange).not.toHaveBeenCalled();
      await press('Enter');
      expect(onChange).toHaveBeenCalledTimes(1);
      expect(onChange).toHaveBeenCalledWith('development');
      expect(trigger.props['aria-expanded']).toBe(false);
      expect(focus).toHaveBeenCalledTimes(1);
    } finally { root.unmount(); }
  });

  it('cancels keyboard navigation with Escape or Tab without committing a new selection', async () => {
    const onChange = vi.fn();
    const focus = vi.fn();
    const root = create(
      <ModernSelect value="stable" onChange={onChange} options={[
        { value: 'stable', label: '正式版' },
        { value: 'development', label: '开发版' },
      ]} />,
      { createNodeMock: (element) => element.props.role === 'combobox' ? { focus } : null },
    );
    try {
      const trigger = root.root.findByProps({ role: 'combobox' });
      await act(async () => { trigger.props.onClick(); });
      await act(async () => { trigger.props.onKeyDown({ key: 'End', target: { tagName: 'BUTTON' }, preventDefault: vi.fn() }); });
      const stopPropagation = vi.fn();
      await act(async () => { trigger.props.onKeyDown({ key: 'Escape', preventDefault: vi.fn(), stopPropagation }); });
      expect(trigger.props['aria-expanded']).toBe(false);
      expect(focus).toHaveBeenCalledTimes(1);
      expect(stopPropagation).toHaveBeenCalledTimes(1);
      await act(async () => { trigger.props.onClick(); });
      const preventDefault = vi.fn();
      await act(async () => { trigger.props.onKeyDown({ key: 'Tab', preventDefault }); });
      expect(trigger.props['aria-expanded']).toBe(false);
      expect(preventDefault).not.toHaveBeenCalled();
      expect(focus).toHaveBeenCalledTimes(1);
      expect(onChange).not.toHaveBeenCalled();
    } finally { root.unmount(); }
  });

  it('selects a filtered result from the search input and removes closed search from the tab order', async () => {
    const onChange = vi.fn();
    const root = create(<ModernSelect searchable value="" onChange={onChange} options={[
      { value: 'retired', label: '旧预设', description: 'daily', disabled: true },
      { value: 'daily', label: '每日签到', description: 'daily' },
      { value: 'manual', label: '手动签到' },
    ]} />);
    try {
      const trigger = root.root.findByProps({ role: 'combobox' });
      const input = root.root.findByType('input');
      expect(input.props.tabIndex).toBe(-1);
      await act(async () => { trigger.props.onClick(); });
      expect(input.props.tabIndex).toBe(0);
      const tabDefault = vi.fn();
      await act(async () => { trigger.props.onKeyDown({ key: 'Tab', target: { tagName: 'BUTTON' }, preventDefault: tabDefault }); });
      expect(trigger.props['aria-expanded']).toBe(true);
      expect(tabDefault).not.toHaveBeenCalled();
      await act(async () => { input.props.onChange({ target: { value: 'daily' } }); });
      const preventDefault = vi.fn();
      await act(async () => { input.props.onKeyDown({ key: ' ', target: { tagName: 'INPUT' }, preventDefault }); });
      expect(preventDefault).not.toHaveBeenCalled();
      expect(onChange).not.toHaveBeenCalled();
      await act(async () => { input.props.onKeyDown({ key: 'ArrowDown', target: { tagName: 'INPUT' }, preventDefault }); });
      await act(async () => { input.props.onKeyDown({ key: 'Enter', target: { tagName: 'INPUT' }, preventDefault }); });
      expect(onChange).toHaveBeenCalledTimes(1);
      expect(onChange).toHaveBeenCalledWith('daily');
      expect(input.props.tabIndex).toBe(-1);
      expect(input.props.value).toBe('');
    } finally { root.unmount(); }
  });

  it('keeps an unavailable saved value visible and cannot change while the control is disabled', async () => {
    const onChange = vi.fn();
    const root = create(<ModernSelect disabled value="removed" onChange={onChange} options={[
      { value: 'removed', label: '已删除预设（当前值）', disabled: true },
      { value: 'auto', label: '自动选择' },
    ]} />);
    try {
      const trigger = root.root.findByProps({ role: 'combobox' });
      expect(collectInstanceText(trigger)).toContain('已删除预设（当前值）');
      expect(trigger.props.disabled).toBe(true);
      await act(async () => {
        trigger.props.onClick();
        trigger.props.onKeyDown({ key: 'ArrowDown', preventDefault: vi.fn() });
        root.root.findAllByProps({ role: 'option' })[1].props.onClick();
      });
      expect(trigger.props['aria-expanded']).toBe(false);
      expect(onChange).not.toHaveBeenCalled();
    } finally { root.unmount(); }
  });

  it('leaves composition keys to the input method before accepting a searched option', async () => {
    const onChange = vi.fn();
    const root = create(<ModernSelect searchable value="daily" onChange={onChange} options={[
      { value: 'daily', label: '每日签到' },
      { value: 'manual', label: '手动签到' },
    ]} />);
    try {
      const trigger = root.root.findByProps({ role: 'combobox' });
      const input = root.root.findByType('input');
      await act(async () => { trigger.props.onClick(); });
      const activeBeforeComposition = trigger.props['aria-activedescendant'];
      for (const key of ['ArrowDown', 'Enter', 'Escape']) {
        const preventDefault = vi.fn();
        await act(async () => {
          input.props.onKeyDown({ key, nativeEvent: { isComposing: true }, target: { tagName: 'INPUT' }, preventDefault });
        });
        expect(preventDefault).not.toHaveBeenCalled();
        expect(trigger.props['aria-expanded']).toBe(true);
        expect(trigger.props['aria-activedescendant']).toBe(activeBeforeComposition);
      }
      await act(async () => {
        input.props.onKeyDown({ key: 'Enter', keyCode: 229, nativeEvent: { isComposing: false }, target: { tagName: 'INPUT' }, preventDefault: vi.fn() });
      });
      expect(onChange).not.toHaveBeenCalled();
      await act(async () => {
        input.props.onKeyDown({ key: 'Enter', nativeEvent: { isComposing: false }, target: { tagName: 'INPUT' }, preventDefault: vi.fn() });
      });
      expect(onChange).toHaveBeenCalledWith('daily');
    } finally { root.unmount(); }
  });

  it('closes an open search when disabled and clears the query before re-enabling', async () => {
    const onChange = vi.fn();
    const options = [{ value: 'daily', label: '每日签到' }, { value: 'manual', label: '手动签到' }];
    const root = create(<ModernSelect searchable value="daily" onChange={onChange} options={options} />);
    try {
      const trigger = root.root.findByProps({ role: 'combobox' });
      const input = root.root.findByType('input');
      await act(async () => { trigger.props.onClick(); });
      await act(async () => { input.props.onChange({ target: { value: 'manual' } }); });
      await act(async () => {
        root.update(<ModernSelect searchable disabled value="daily" onChange={onChange} options={options} />);
      });
      expect(trigger.props['aria-expanded']).toBe(false);
      expect(input.props.value).toBe('');
      expect(input.props.tabIndex).toBe(-1);
      await act(async () => {
        root.update(<ModernSelect searchable value="daily" onChange={onChange} options={options} />);
      });
      await act(async () => { trigger.props.onClick(); });
      expect(root.root.findAllByProps({ role: 'option' })).toHaveLength(2);
      expect(onChange).not.toHaveBeenCalled();
    } finally { root.unmount(); }
  });

  it('renders icon nodes for the selected option', () => {
    const root = create(
      <ModernSelect
        value="nvidia"
        onChange={() => {}}
        options={[
          {
            value: 'nvidia',
            label: 'NVIDIA',
            description: 'NVIDIA 品牌图标',
            iconNode: <span>🟢</span>,
          } as any,
        ]}
      />,
    );

    expect(collectText(root.root)).toContain('🟢');
    expect(collectText(root.root)).toContain('NVIDIA');
  });

  it('filters searchable options by label and description keywords', async () => {
    const root = create(
      <ModernSelect
        searchable
        searchPlaceholder="筛选站点"
        value=""
        onChange={() => {}}
        options={[
          { value: 'alpha', label: 'Alpha Mirror', description: 'https://alpha.example.com' },
          { value: 'beta', label: 'Beta Relay (codex)', description: 'https://beta.example.com' },
          { value: 'gamma', label: 'Gamma API', description: 'https://third.example.com' },
        ]}
      />,
    );

    const trigger = root.root.find((node) => (
      node.type === 'button'
      && typeof node.props.className === 'string'
      && node.props.className.includes('modern-select-trigger')
    ));

    await act(async () => {
      trigger.props.onClick();
    });

    const searchInput = root.root.find((node) => (
      node.type === 'input'
      && node.props.placeholder === '筛选站点'
    ));

    await act(async () => {
      searchInput.props.onChange({ target: { value: 'codex' } });
    });

    let optionButtons = root.root.findAll((node) => (
      node.type === 'button'
      && typeof node.props.className === 'string'
      && node.props.className.includes('modern-select-option')
    ));
    expect(optionButtons.map((node) => collectInstanceText(node))).toEqual(['Beta Relay (codex)https://beta.example.com']);

    await act(async () => {
      searchInput.props.onChange({ target: { value: 'third.example.com' } });
    });

    optionButtons = root.root.findAll((node) => (
      node.type === 'button'
      && typeof node.props.className === 'string'
      && node.props.className.includes('modern-select-option')
    ));
    expect(optionButtons.map((node) => collectInstanceText(node))).toEqual(['Gamma APIhttps://third.example.com']);
  });
});
