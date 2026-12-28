// @vitest-environment jsdom
import { useState } from 'react';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, expect, it } from 'vitest';
import { useKeptFocus } from './useKeptFocus';

afterEach(cleanup);

/** 每一行有“忽略”和“删除”。忽略以后只收走那个按钮，删除以后整行都没了。 */
function List() {
  useKeptFocus();
  const [names, setNames] = useState(['甲', '乙', '丙']);
  const [ignored, setIgnored] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  return (
    <>
      <input aria-label="搜索" />
      <button disabled={busy} onClick={() => setBusy(true)}>
        刷新
      </button>
      <button onClick={() => setBusy(false)}>刷新完成</button>
      <ul>
        {names.map((name) => (
          <li key={name} aria-label={name}>
            {!ignored.includes(name) && (
              <button onClick={() => setIgnored([...ignored, name])}>{`忽略 ${name}`}</button>
            )}
            <button onClick={() => setNames(names.filter((item) => item !== name))}>{`删除 ${name}`}</button>
          </li>
        ))}
      </ul>
    </>
  );
}

const button = (name: string) => screen.getByRole<HTMLButtonElement>('button', { name });
/** 用键盘走到这个按钮，按回车。 */
function use(name: string) {
  act(() => button(name).focus());
  fireEvent.click(button(name));
}
const focused = () => document.activeElement?.getAttribute('aria-label') ?? document.activeElement?.textContent;

it('用过的按钮收走以后，焦点在它那一行', async () => {
  render(<List />);
  use('忽略 乙');
  await waitFor(() => expect(focused()).toBe('乙'));
  // 离开以后这一行不再能聚焦，不多出一个 Tab 停靠点。
  act(() => button('删除 乙').focus());
  expect(screen.getByRole('listitem', { name: '乙' }).hasAttribute('tabindex')).toBe(false);
});

it('整行都没了时，焦点到顶上来的那一行；删的是最后一行就到上一行', async () => {
  render(<List />);
  use('删除 乙');
  await waitFor(() => expect(focused()).toBe('丙'));
  use('删除 丙');
  await waitFor(() => expect(focused()).toBe('甲'));
});

it('按钮只是暂时不能用，恢复以后焦点回到它上面', async () => {
  render(<List />);
  // jsdom 不会让已禁用的按钮失焦，模拟浏览器禁用按钮时的失焦事件。
  const refresh = button('刷新');
  act(() => refresh.focus());
  await act(async () => {
    refresh.blur();
    fireEvent.click(refresh);
  });
  expect(document.activeElement).toBe(document.body);
  fireEvent.click(button('刷新完成'));
  await waitFor(() => expect(focused()).toBe('刷新'));
});

it('焦点已经在别处，或者只是点了空白处，都不抢', async () => {
  render(<List />);
  const search = screen.getByRole('textbox', { name: '搜索' });
  act(() => button('忽略 甲').focus());
  act(() => search.focus());
  fireEvent.click(button('忽略 甲'));
  await waitFor(() => expect(screen.queryByRole('button', { name: '忽略 甲' })).toBeNull());
  expect(document.activeElement).toBe(search);
  act(() => search.blur());
  fireEvent.click(button('删除 甲'));
  await waitFor(() => expect(screen.queryByRole('listitem', { name: '甲' })).toBeNull());
  expect(document.activeElement).toBe(document.body);
});
