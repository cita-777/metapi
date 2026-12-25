// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it } from 'vitest';
import { ModelScope } from '@/pages/management/ModelScope';
import { renderPage, setupPageTests } from '@/testing/page';
import { TagPicker } from './TagPicker';

setupPageTests();

function Tags({ initial = [] }: { initial?: string[] }) {
  const [values, setValues] = useState(initial);
  return <TagPicker label="标签" placeholder="不限" values={values} onChange={setValues} />;
}

function Models({ available }: { available: string[] }) {
  const [values, setValues] = useState<string[]>([]);
  return <ModelScope label="模型" placeholder="不限" values={values} onChange={setValues} available={available} />;
}

const chosen = (label: string) => {
  const list = screen.queryByRole('list', { name: `已选的${label}` });
  return list ? within(list).getAllByRole('button', { name: /^移除 / }).map((item) => item.getAttribute('aria-label')!.slice(3)) : [];
};
const type = (value: string) => {
  const input = screen.getByRole('textbox', { name: '标签' });
  fireEvent.change(input, { target: { value } });
  return input;
};

it('按 Enter 添加，去掉首尾空格，不重复，也不提交外层表单', () => {
  renderPage(<Tags />);
  fireEvent.keyDown(type('  alpha '), { key: 'Enter' });
  expect(chosen('标签')).toEqual(['alpha']);
  expect(screen.getByRole<HTMLInputElement>('textbox', { name: '标签' }).value).toBe('');
  // 返回 false 表示默认行为已经拦下。
  expect(fireEvent.keyDown(type('beta'), { key: 'Enter' })).toBe(false);
  fireEvent.keyDown(type('alpha'), { key: 'Enter' });
  expect(chosen('标签')).toEqual(['alpha', 'beta']);
});

it('输入法选词时的 Enter 和空白内容不添加', () => {
  renderPage(<Tags />);
  fireEvent.keyDown(type('ceshi'), { key: 'Enter', isComposing: true });
  expect(chosen('标签')).toEqual([]);
  fireEvent.keyDown(type('   '), { key: 'Enter' });
  expect(chosen('标签')).toEqual([]);
});

it('输入后直接去点别处，内容也算进去', () => {
  renderPage(<Tags />);
  fireEvent.blur(type('alpha'));
  expect(chosen('标签')).toEqual(['alpha']);
});

it('可以单独移除，也可以全部清空', () => {
  renderPage(<Tags initial={['alpha', 'beta', 'gamma']} />);
  fireEvent.click(screen.getByRole('button', { name: '移除 beta' }));
  expect(chosen('标签')).toEqual(['alpha', 'gamma']);
  fireEvent.click(screen.getByRole('button', { name: '清空' }));
  expect(chosen('标签')).toEqual([]);
});

it('知道有哪些模型时，键盘搜索后按 Enter 选中，也能添加列表里没有的', async () => {
  renderPage(<Models available={['model-a', 'model-b']} />);
  const search = screen.getByRole('combobox', { name: '模型' });
  fireEvent.keyDown(search, { key: 'ArrowDown' });
  await screen.findByRole('option', { name: 'model-a' });
  fireEvent.change(search, { target: { value: 'model-b' } });
  await waitFor(() => expect(screen.queryByRole('option', { name: 'model-a' })).toBeNull());
  fireEvent.keyDown(search, { key: 'Enter' });
  await waitFor(() => expect(chosen('模型')).toEqual(['model-b']));
  fireEvent.keyDown(search, { key: 'ArrowDown' });
  fireEvent.change(search, { target: { value: 'model-x' } });
  await screen.findByRole('option', { name: /model-x/ });
  fireEvent.keyDown(search, { key: 'Enter' });
  await waitFor(() => expect(chosen('模型')).toEqual(['model-b', 'model-x']));
});

it('输入完整名称后按 Enter，选中的是它而不是名字更长的另一项', async () => {
  renderPage(<Models available={['model-a:batch', 'model-a']} />);
  const search = screen.getByRole('combobox', { name: '模型' });
  fireEvent.keyDown(search, { key: 'ArrowDown' });
  await screen.findByRole('option', { name: 'model-a:batch' });
  fireEvent.change(search, { target: { value: 'model-a' } });
  await waitFor(() => expect(screen.getAllByRole('option')[0]!.textContent).toBe('model-a'));
  fireEvent.keyDown(search, { key: 'Enter' });
  await waitFor(() => expect(chosen('模型')).toEqual(['model-a']));
});
