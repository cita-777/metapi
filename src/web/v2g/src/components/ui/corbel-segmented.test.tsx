// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { CorbelSegmented } from './corbel-dashboard';

setupPageTests();

const ITEMS = [
  { id: 'a', label: '甲' },
  { id: 'b', label: '乙' },
  { id: 'c', label: '丙' },
] as const;

function Segments({ tabs = false }: { tabs?: boolean }) {
  const [value, setValue] = useState<'a' | 'b' | 'c'>('a');
  return <CorbelSegmented label="分段" tabs={tabs} items={ITEMS} value={value} onChange={setValue} counts={{ b: 1200 }} />;
}

it('标出当前的一段，数量悬停时是完整数字', () => {
  renderPage(<Segments />);
  expect(screen.getByRole('group', { name: '分段' })).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: /乙/ }));
  expect(screen.getAllByRole('button').map((item) => item.getAttribute('aria-pressed'))).toEqual([
    'false',
    'true',
    'false',
  ]);
  expect(screen.getByTitle('1,200')).toBeTruthy();
});

it('标签页用左右键切换，焦点跟着走，两头相接', () => {
  renderPage(<Segments tabs />);
  const tabs = screen.getAllByRole('tab');
  const press = (key: string) => fireEvent.keyDown(document.activeElement!, { key });
  tabs[0]!.focus();
  press('ArrowRight');
  expect(tabs[1]!.getAttribute('aria-selected')).toBe('true');
  expect(document.activeElement).toBe(tabs[1]);
  press('ArrowLeft');
  press('ArrowLeft');
  expect(tabs[2]!.getAttribute('aria-selected')).toBe('true');
  // 整组只占一个 Tab 位置。
  expect(tabs.map((tab) => tab.tabIndex)).toEqual([-1, -1, 0]);
});
