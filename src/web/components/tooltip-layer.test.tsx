// @vitest-environment jsdom
import { act } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { expect, it, vi } from 'vitest';
import App from '../App.js';
import { renderDom } from '../test-utils/renderer.js';

it('悬停时由 App 将提示挂到 body，离开后消失', async () => {
  vi.stubGlobal('matchMedia', () => ({
    matches: false, addEventListener() {}, removeEventListener() {},
  }));
  const host = await renderDom(
    <MemoryRouter>
      <App />
      <button data-tooltip="Quota details"><span>Quota</span></button>
    </MemoryRouter>,
  );
  expect(document.body.dataset.tooltipPortal).toBe('true');
  const target = host.querySelector('button[data-tooltip] span')!;
  await act(async () => { target.dispatchEvent(new MouseEvent('mouseover', { bubbles: true })); });
  await act(async () => { await new Promise<void>((done) => requestAnimationFrame(() => done())); });

  const bubble = document.querySelector<HTMLElement>('body > .tooltip-layer .tooltip-bubble');
  expect(bubble?.textContent).toBe('Quota details');
  expect(getComputedStyle(bubble!).position).toBe('fixed');
  expect(getComputedStyle(bubble!).visibility).toBe('visible');

  await act(async () => { target.dispatchEvent(new MouseEvent('mouseout', { bubbles: true })); });
  expect(document.querySelector('.tooltip-layer')).toBeNull();
});
