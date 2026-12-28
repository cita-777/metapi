// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { account } from '@/testing/records';
import { ConnectionPanel } from './ConnectionPanel';

setupPageTests();

function renderBalances(balances: (number | null)[]) {
  const accounts = balances.map((balance, id) => account({ id, displayName: `连接 ${id}`, balance }));
  renderPage(<ConnectionPanel accounts={accounts} onOpen={vi.fn()} />, { width: 375 });
  return screen.getByRole('region', { name: '连接总览' });
}

it('总余额和单个连接的大额读数同时展示缩写和完整美元值，无需悬停', () => {
  const panel = renderBalances([12_345_678_901.125, -1_000_000_000.25, null, null]);
  expect(panel.textContent).toContain('$11.35B');
  expect(screen.getByText('$11,345,678,900.875')).toBeTruthy();

  const lamp = screen.getByRole('button', { name: '连接 1，可用' });
  fireEvent.focus(lamp);
  expect(panel.textContent).toContain('-$1.00B');
  expect(screen.getByText('-$1,000,000,000.25')).toBeTruthy();
  fireEvent.blur(lamp);
  expect(screen.getByText('$11,345,678,900.875')).toBeTruthy();
});

it('常规余额保留分组和两位小数，不足一美分的读数保留有效数字', () => {
  const panel = renderBalances([1_234.5, 0.0000123456, null, null]);
  expect(panel.textContent).toContain('$1,234.50');
  fireEvent.focus(screen.getByRole('button', { name: '连接 1，可用' }));
  expect(panel.textContent).toContain('$0.00001235');
});
