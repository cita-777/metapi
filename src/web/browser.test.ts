// @vitest-environment jsdom
import { afterEach, expect, it, vi } from 'vitest';
import { copyToClipboard, createUuid } from './browser';

afterEach(() => {
  vi.unstubAllGlobals();
  Reflect.deleteProperty(document, 'execCommand');
});

it('没有 crypto.randomUUID 时仍生成互不相同的 v4 UUID', () => {
  vi.stubGlobal('crypto', { getRandomValues: crypto.getRandomValues.bind(crypto) });
  const ids = Array.from({ length: 50 }, createUuid);
  for (const id of ids) expect(id).toMatch(/^[\da-f]{8}-[\da-f]{4}-4[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/);
  expect(new Set(ids).size).toBe(ids.length);
});

it.each([true, false])('没有剪贴板接口时改用 execCommand，返回 %s 时如实报告', async (copied) => {
  const button = document.body.appendChild(document.createElement('button'));
  button.focus();
  let selected = '';
  Object.defineProperty(document, 'execCommand', { configurable: true, value: () => {
    const field = document.activeElement as HTMLTextAreaElement;
    selected = field.value.slice(field.selectionStart, field.selectionEnd);
    return copied;
  } });

  const result = copyToClipboard('sk-synthetic');
  if (copied) await expect(result).resolves.toBeUndefined();
  else await expect(result).rejects.toThrow('复制失败');
  expect(selected).toBe('sk-synthetic');
  expect(document.querySelector('textarea')).toBeNull();
  expect(document.activeElement).toBe(button);
  button.remove();
});
