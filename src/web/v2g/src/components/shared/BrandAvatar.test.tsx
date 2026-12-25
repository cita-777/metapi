// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { BrandAvatar } from './BrandAvatar';

setupPageTests();

it('图标加载失败时换成字标', () => {
  const view = renderPage(<BrandAvatar model="gpt-4o" />);
  const icon = screen.getByRole<HTMLImageElement>('img', { name: 'OpenAI' });
  expect(icon.tagName).toBe('IMG');
  fireEvent.error(icon);
  expect(view.container.querySelector('img')).toBeNull();
  expect(view.container.textContent).toContain('O');
});

it('没有收录的品牌直接写字标', () => {
  const view = renderPage(<BrandAvatar model="zzz-unknown" />);
  expect(view.container.querySelector('img')).toBeNull();
  expect(view.container.textContent).toContain('Z');
});
