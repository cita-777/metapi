// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { DateTimeRange } from './DateTimeRange';
import { FacetFilter } from './FacetFilter';

setupPageTests();

const options = (count: number) =>
  Array.from({ length: count }, (_, index) => ({ key: `k${index + 1}`, label: `选项 ${index + 1}` }));
const openFilters = async () => {
  fireEvent.click(screen.getByRole('button', { name: '筛选' }));
  return within(await screen.findByRole('group', { name: '品牌' }));
};

function Page({ count, initial = null }: { count: number; initial?: string | null }) {
  const [value, setValue] = useState<string | null>(initial);
  return (
    <FacetFilter groups={[{ id: 'brand', label: '品牌', items: options(count), value, onChange: setValue }]} />
  );
}

it('选中的条件写在按钮后面，再点一次或点小标签都能取消', async () => {
  renderPage(<Page count={3} />);
  const group = await openFilters();
  const option = group.getByRole('button', { name: '选项 2' });
  fireEvent.click(option);
  expect(option.getAttribute('aria-pressed')).toBe('true');
  expect(screen.getByRole('button', { name: '清除品牌筛选', hidden: true }).textContent).toBe('选项 2');
  fireEvent.click(option);
  expect(screen.queryByRole('button', { name: '清除品牌筛选', hidden: true })).toBeNull();
  fireEvent.click(option);
  fireEvent.click(screen.getByRole('button', { name: '清除品牌筛选', hidden: true }));
  expect(screen.queryByRole('button', { name: '清除品牌筛选', hidden: true })).toBeNull();
});

it('选项很多时先列一部分，已经选中的一定列出来', async () => {
  renderPage(<Page count={20} initial="k18" />);
  const group = await openFilters();
  expect(group.getByRole('button', { name: '选项 18' })).toBeTruthy();
  expect(group.queryByRole('button', { name: '选项 17' })).toBeNull();
  fireEvent.click(group.getByRole('button', { name: '还有 10 项' }));
  expect(group.getAllByRole('button')).toHaveLength(20);
});

it('只多出一两项时直接全部列出', async () => {
  renderPage(<Page count={12} />);
  expect((await openFilters()).getAllByRole('button')).toHaveLength(12);
});

it('只有一个选项时没有可筛的，不显示按钮', () => {
  renderPage(<Page count={1} />);
  expect(screen.queryByRole('button')).toBeNull();
});

it('日期这类控件生效时也有小标签，可以单独清除', () => {
  const onClear = vi.fn();
  renderPage(
    <FacetFilter
      groups={[]}
      controls={[
        { id: 'date', label: '日期', value: '12-01 起', onClear, control: null },
        { id: 'other', label: '其他', value: null, onClear: () => {}, control: null },
      ]}
    />,
  );
  expect(screen.queryByRole('button', { name: '清除其他筛选' })).toBeNull();
  const chip = screen.getByRole('button', { name: '清除日期筛选' });
  expect(chip.textContent).toBe('12-01 起');
  fireEvent.click(chip);
  expect(onClear).toHaveBeenCalledOnce();
});

it('浮层有名称；用小标签清除后，焦点回到“筛选”按钮', async () => {
  renderPage(<Page count={3} initial="k2" />);
  fireEvent.click(screen.getByRole('button', { name: '清除品牌筛选' }));
  expect(document.activeElement).toBe(screen.getByRole('button', { name: '筛选' }));
  await openFilters();
  expect(screen.getByRole('dialog', { name: '筛选' })).toBeTruthy();
});

it('手机上从底部展开，选中后不关闭；按 Esc 关闭后焦点回到“筛选”按钮', async () => {
  renderPage(<Page count={3} />, { width: 390 });
  const button = screen.getByRole('button', { name: '筛选' });
  fireEvent.click(button);
  const sheet = await screen.findByRole('dialog', { name: '筛选' });
  expect(within(sheet).getByRole('button', { name: '关闭筛选' })).toBeTruthy();
  await waitFor(() => expect(sheet.contains(document.activeElement)).toBe(true));
  const option = within(sheet).getByRole('button', { name: '选项 2' });
  fireEvent.click(option);
  expect(option.getAttribute('aria-pressed')).toBe('true');
  fireEvent.keyDown(sheet, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(button));
  const chip = screen.getByRole('button', { name: '清除品牌筛选' });
  expect(chip.textContent).toBe('选项 2');
  fireEvent.click(chip);
  expect(screen.queryByRole('button', { name: '清除品牌筛选' })).toBeNull();
  expect(document.activeElement).toBe(button);
});

it('手机上点关闭按钮和嵌套日期面板分级返回后，焦点都回到“筛选”按钮', async () => {
  function WithDate() {
    const [from, setFrom] = useState('');
    const [to, setTo] = useState('');
    return (
      <FacetFilter
        groups={[]}
        controls={[
          {
            id: 'time',
            label: '时间',
            value: from || to ? [from, to].join(' – ') : null,
            onClear: () => {
              setFrom('');
              setTo('');
            },
            control: <DateTimeRange from={from} to={to} onFromChange={setFrom} onToChange={setTo} />,
          },
        ]}
      />
    );
  }
  renderPage(<WithDate />, { width: 390 });
  const button = screen.getByRole('button', { name: '筛选' });
  fireEvent.click(button);
  let sheet = await screen.findByRole('dialog', { name: '筛选' });
  fireEvent.click(within(sheet).getByRole('button', { name: '起始时间' }));
  const picker = await screen.findByRole('dialog', { name: '起始时间' });
  // 第一次按 Esc 只关闭嵌套的日期面板，筛选面板留在原地。
  fireEvent.keyDown(picker, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog', { name: '起始时间' })).toBeNull());
  expect(screen.getByRole('dialog', { name: '筛选' })).toBeTruthy();
  // 点关闭按钮收起筛选面板，焦点回到“筛选”按钮。
  fireEvent.click(within(sheet).getByRole('button', { name: '关闭筛选' }));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: '筛选' })).toBeNull());
  await waitFor(() => expect(document.activeElement).toBe(button));

  // 再打开选一个时间后，点外部小标签也能清除并把焦点还给“筛选”按钮。
  fireEvent.click(button);
  sheet = await screen.findByRole('dialog', { name: '筛选' });
  fireEvent.click(within(sheet).getByRole('button', { name: '起始时间' }));
  const input = await within(await screen.findByRole('dialog', { name: '起始时间' })).findByRole('textbox', { name: '起始时间' });
  fireEvent.change(input, { target: { value: '2026-01-02 03:04' } });
  fireEvent.click(screen.getByRole('button', { name: '应用' }));
  await waitFor(() => expect(screen.queryByRole('dialog', { name: '起始时间' })).toBeNull());
  fireEvent.keyDown(sheet, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByRole('dialog', { name: '筛选' })).toBeNull());
  const chip = screen.getByRole('button', { name: '清除时间筛选' });
  fireEvent.click(chip);
  expect(screen.queryByRole('button', { name: '清除时间筛选' })).toBeNull();
  expect(document.activeElement).toBe(button);
});
