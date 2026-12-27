// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { TierSplit, type Adjust } from './TierSplit';

setupPageTests();

function split(left: number, right: number) {
  const adjust = vi.fn<Adjust>(() => true);
  const parts = [left, right].map((share, index) => ({
    id: String(index), name: String(index), share, percent: share, state: 'on' as const,
  }));
  renderPage(
    <TierSplit parts={parts} lit grab={() => adjust} active={null} onActive={() => {}} onOpen={() => {}} />,
  );
  return { slider: screen.getByRole('slider'), adjust };
}

it.each([
  [0.5, 99.5, 'ArrowLeft'],
  [99.5, 0.5, 'ArrowRight'],
] as const)('向外移动 %s / %s 的分界线时，小份额不会反向增加', (left, right, key) => {
  const { slider, adjust } = split(left, right);
  const expected = new Map([['0', left], ['1', right]]);
  fireEvent.keyDown(slider, { key });
  expect(adjust).toHaveBeenCalledWith(expected);
  adjust.mockClear();
  vi.spyOn(Element.prototype, 'clientWidth', 'get').mockReturnValue(110);
  fireEvent.pointerDown(slider, { button: 0, pointerId: 1, clientX: 50 });
  fireEvent.pointerMove(window, { pointerId: 1, clientX: key === 'ArrowLeft' ? 45 : 55 });
  fireEvent.pointerUp(window, { pointerId: 1 });
  expect(adjust).toHaveBeenCalledWith(expected);
});

it.each([['ArrowLeft', 1], ['ArrowRight', 99]] as const)('等分时按 %s 最多调到一侧只剩 1%', (key, limit) => {
  const { slider, adjust } = split(50, 50);
  // 模拟权重取整后一直没有变化，让按键处理走到边界。
  adjust.mockReturnValue(false);
  fireEvent.keyDown(slider, { key });
  expect(adjust).toHaveBeenLastCalledWith(new Map([['0', limit], ['1', 100 - limit]]));
});
