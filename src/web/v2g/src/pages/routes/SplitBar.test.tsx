// @vitest-environment jsdom
import { screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { SplitBar } from './SplitBar';
import type { SplitPart } from './routePresentation';

setupPageTests();

const idle = (name: string, status: string): SplitPart => ({
  id: name, name, status, state: 'warn', more: '', share: 0, percent: 0, tier: 0, weight: 10,
});

it('冷却和最近失败都显示警告，但不会合并计数', () => {
  renderPage(<SplitBar parts={[idle('甲', '冷却中'), idle('乙', '最近失败过')]} />);
  expect(screen.getByText('冷却')).toBeTruthy();
  expect(screen.getByText('甲')).toBeTruthy();
  expect(screen.queryByText('×2')).toBeNull();
});

it('只合并显示相同原因的通道', () => {
  renderPage(<SplitBar parts={[idle('甲', '冷却中'), idle('乙', '最近失败过'), idle('丙', '冷却中')]} />);
  expect(screen.getByText('冷却')).toBeTruthy();
  expect(screen.getByText('×2')).toBeTruthy();
});
