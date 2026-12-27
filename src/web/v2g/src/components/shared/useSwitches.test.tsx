// @vitest-environment jsdom
import { useMemo, useState } from 'react';
import { act, fireEvent, screen, waitFor } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { Switch } from '@/components/ui/controls';
import { renderPage, setupPageTests } from '@/testing/page';
import { pause } from '@/testing/pause';
import { clearAuthSession } from '../../../../authSession';
import { inTurn } from './inTurn';
import { RowFailure } from './RowFailure';
import { flipPicked, useSwitches, type SwitchOptions } from './useSwitches';

setupPageTests();

interface Thing {
  id: number;
  name: string;
  on: boolean;
}

/** 服务器上都开着。 */
const things = (...names: string[]) => names.map((name, index): Thing => ({ id: index + 1, name, on: true }));

function List({
  stored,
  ...options
}: { stored: Thing[] } & Pick<SwitchOptions<Thing>, 'save' | 'atOnce' | 'onSaved'>) {
  const [read, setRead] = useState(stored);
  const [language, setLanguage] = useState(0);
  // 切换语言时要重算一份，内容和读到的一样。
  const rows = useMemo(() => read.map((row) => ({ ...row })), [read, language]);
  const power = useSwitches<Thing>({
    ...options,
    rows,
    source: read,
    isOn: ({ on }) => on,
    turn: (row, on) => ({ ...row, on }),
    nameOf: ({ name }) => name,
    domains: [],
    view: '',
  });
  const flipAll = (on: boolean) => void flipPicked(power, power.rows, on, (count) => `${count} 条`);
  return (
    <>
      <button onClick={() => flipAll(true)}>全部启用</button>
      <button onClick={() => flipAll(false)}>全部停用</button>
      <button onClick={() => setLanguage(language + 1)}>切换语言</button>
      <button onClick={() => setRead([...stored])}>重新读取</button>
      <ul>
        {power.rows.map((row) => {
          const failure = power.failure(row);
          return (
            <li key={row.id}>
              <Switch aria-label={row.name} {...power.propsOf(row)} />
              {failure && <RowFailure failure={failure} />}
            </li>
          );
        })}
      </ul>
    </>
  );
}

const press = (name: string) => fireEvent.click(screen.getByRole('button', { name }));
const flip = (name: string) => fireEvent.click(screen.getByRole('switch', { name }));
/** 每个开关是不是开着，从上到下。 */
const shown = () => screen.getAllByRole('switch').map((item) => item.getAttribute('aria-checked') === 'true');
const alertText = async () => (await screen.findByRole('alert')).textContent;
/** 全都保存完了。 */
const settled = () =>
  waitFor(() =>
    expect(screen.getAllByRole('switch').filter((item) => item.getAttribute('aria-busy') === 'true')).toEqual([]),
  );

it('保存好以后一直显示拨到的值，重新读到才换成服务器上的；切换语言不算', async () => {
  renderPage(<List stored={things('甲')} save={async () => {}} />);
  flip('甲');
  await settled();
  press('切换语言');
  expect(shown()).toEqual([false]);
  // 别处又把它启用了。
  press('重新读取');
  expect(shown()).toEqual([true]);
});

it('还没轮到保存就全拨了回来，什么也不发，也没有可撤销的', async () => {
  const save = vi.fn(async () => {});
  const before = pause();
  void inTurn(() => before.done);
  renderPage(<List stored={things('甲', '乙')} save={save} />);
  press('全部停用');
  expect(shown()).toEqual([false, false]);
  press('全部启用');
  expect(shown()).toEqual([true, true]);
  before.finish();
  expect(await screen.findByText('已启用 2 条')).toBeTruthy();
  expect(save).not.toHaveBeenCalled();
  expect(screen.queryByText(/已停用/)).toBeNull();
  expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
});

it('太多时分几次保存，哪一次没成功只算那一次的，成功的可以撤销', async () => {
  const save = vi.fn(async (rows: Thing[], _on: boolean) => {
    if (rows.some(({ name }) => name === '丙')) throw new Error('数据库正忙');
  });
  renderPage(<List stored={things('甲', '乙', '丙')} save={save} atOnce={2} />);
  press('全部停用');
  expect(await alertText()).toBe('1 条没有停用丙数据库正忙');
  expect(await screen.findByText('已停用 2 条')).toBeTruthy();
  expect(shown()).toEqual([false, false, true]);
  press('撤销');
  expect(await screen.findByText('已撤销')).toBeTruthy();
  expect(shown()).toEqual([true, true, true]);
  expect(save.mock.calls.map(([rows, on]) => [rows.map(({ name }) => name), on])).toEqual([
    [['甲', '乙'], false],
    [['丙'], false],
    [['甲', '乙'], true],
  ]);
});

it('停用已经保存，接着启用没成功，就显示停用', async () => {
  const first = pause();
  const save = vi.fn(async (_rows: Thing[], on: boolean) => {
    if (on) throw new Error('数据库正忙');
    await first.done;
  });
  renderPage(<List stored={things('甲')} save={save} />);
  flip('甲');
  await waitFor(() => expect(save).toHaveBeenCalledTimes(1));
  flip('甲');
  expect(shown()).toEqual([true]);
  first.finish();
  expect(await alertText()).toContain('没有启用：数据库正忙');
  expect(shown()).toEqual([false]);
});

it('一条都没保存上时，不接着做保存以后的事', async () => {
  const onSaved = vi.fn();
  const refuse = async (rows: Thing[]) => rows.map(({ id }) => ({ id, message: '已被删除' }));
  renderPage(<List stored={things('甲', '乙')} save={refuse} onSaved={onSaved} />);
  press('全部停用');
  expect(await alertText()).toBe('2 条没有停用甲已被删除乙已被删除');
  expect(shown()).toEqual([true, true]);
  expect(onSaved).not.toHaveBeenCalled();
  expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
});

it('退出登录以后，剩下的不再保存，也不再提示', async () => {
  const save = vi.fn(async () => {});
  const before = pause();
  void inTurn(() => before.done);
  renderPage(<List stored={things('甲', '乙')} save={save} />);
  press('全部停用');
  await act(async () => {
    clearAuthSession();
    before.finish();
    // 轮到这一件时，前面的都做完了。
    await inTurn(async () => {});
  });
  expect(save).not.toHaveBeenCalled();
  expect(screen.queryByText(/条/)).toBeNull();
});
