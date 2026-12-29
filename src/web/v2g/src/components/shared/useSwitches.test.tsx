// @vitest-environment jsdom
import { useMemo, useState } from 'react';
import { act, fireEvent, renderHook, screen, waitFor } from '@testing-library/react';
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

it('还没轮到保存就全拨了回来，不发请求也不提示已停用', async () => {
  const save = vi.fn(async () => {});
  const before = pause();
  void inTurn(() => before.done);
  renderPage(<List stored={things('甲', '乙')} save={save} />);
  press('全部停用');
  expect(shown()).toEqual([false, false]);
  press('全部启用');
  expect(shown()).toEqual([true, true]);
  // 换语言会重算 rows，但没有从服务器读到另一份数据。
  press('切换语言');
  before.finish();
  expect(await screen.findByText('已启用 2 条')).toBeTruthy();
  expect(save).not.toHaveBeenCalled();
  expect(screen.queryByText(/已停用/)).toBeNull();
  expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
});

it.each([false, true])('排队时读到已停用，拨回启用仍保存到最新记录，保存失败为 %s', async (fails) => {
  const before = pause();
  void inTurn(() => before.done);
  const stored = things('甲');
  const save = vi.fn(async () => {
    if (fails) throw new Error('数据库正忙');
  });
  renderPage(<List stored={stored} save={save} />);
  flip('甲');
  flip('甲');
  stored[0] = { id: 1, name: '甲改名', on: false };
  press('重新读取');
  before.finish();
  await settled();
  expect(save).toHaveBeenCalledExactlyOnceWith(stored, true, expect.anything());
  if (fails) expect(await alertText()).toContain('没有启用：数据库正忙');
  expect(shown()).toEqual([!fails]);
});

it('请求在途时读到新状态，失败后不把旧基线盖回去', async () => {
  const writing = pause();
  const stored = things('甲');
  const save = vi.fn(async () => {
    await writing.done;
    throw new Error('数据库正忙');
  });
  renderPage(<List stored={stored} save={save} />);
  flip('甲');
  await vi.waitFor(() => expect(save).toHaveBeenCalledOnce());
  stored[0] = { id: 1, name: '甲', on: false };
  press('重新读取');
  writing.finish();
  await settled();
  expect(shown()).toEqual([false]);
  expect(screen.queryByRole('alert')).toBeNull();
});

it('分批保存时只弹回失败的记录，重试只提交没保存上的', async () => {
  let busy = true;
  const save = vi.fn(async (rows: Thing[], _on: boolean) => {
    if (rows.some(({ name }) => name === '丙') && busy) throw new Error('数据库正忙');
  });
  renderPage(<List stored={things('甲', '乙', '丙')} save={save} atOnce={2} />);
  press('全部停用');
  expect(await alertText()).toBe('1 条没有停用丙数据库正忙');
  expect(await screen.findByText('已停用 2 条')).toBeTruthy();
  expect(shown()).toEqual([false, false, true]);
  expect(screen.queryByRole('button', { name: '撤销' })).toBeNull();
  busy = false;
  press('全部停用');
  await settled();
  expect(shown()).toEqual([false, false, false]);
  expect(save.mock.calls.map(([rows, on]) => [rows.map(({ name }) => name), on])).toEqual([
    [['甲', '乙'], false],
    [['丙'], false],
    [['丙'], false],
  ]);
});

it('选中正在单独保存的和原本已停用的记录，等回执再确认，连点也只提交一次', async () => {
  const writing = pause();
  const stored = things('甲', '乙');
  stored[1]!.on = false;
  const save = vi.fn(() => writing.done);
  renderPage(<List stored={stored} save={save} />);
  flip('甲');
  try {
    await vi.waitFor(() => expect(save).toHaveBeenCalledOnce());
    press('全部停用');
    press('全部停用');
    expect(screen.queryByText(/已停用/)).toBeNull();
  } finally {
    writing.finish();
  }
  await settled();
  expect(screen.getByText('已停用 2 条')).toBeTruthy();
  expect(save).toHaveBeenCalledExactlyOnceWith([stored[0]], false, expect.anything());
});

it('默认按批次处理错误，某批抛错仍可保存后续批次', async () => {
  const save = vi.fn<SwitchOptions<Thing>['save']>()
    .mockResolvedValueOnce([])
    .mockRejectedValueOnce(new Error('数据库正忙'))
    .mockResolvedValueOnce([]);
  renderPage(<List stored={things('甲', '乙', '丙')} save={save} atOnce={1} />);
  press('全部停用');
  expect(await alertText()).toBe('1 条没有停用乙数据库正忙');
  expect(shown()).toEqual([false, true, false]);
  expect(save).toHaveBeenCalledTimes(3);
});

it('重试期间收起上次的失败明细，再次部分失败只显示本次结果，不收起另一组开关的提示', async () => {
  const retry = pause();
  const save = vi.fn<SwitchOptions<Thing>['save']>()
    .mockResolvedValueOnce([{ id: 1, message: '记录已变更' }, { id: 2, message: '数据库正忙' }])
    .mockImplementationOnce(async () => {
      await retry.done;
      return [{ id: 2, message: '请稍后重试' }];
    });
  renderPage(
    <>
      <List stored={things('甲', '乙', '丙')} save={save} />
      <List stored={things('丁')} save={async () => [{ id: 1, message: '没有权限' }]} />
    </>,
  );
  const [batch, other] = screen.getAllByRole('button', { name: '全部停用' });
  const alerts = () => screen.queryAllByRole('alert').map((alert) => alert.textContent).sort();
  const independent = '1 条没有停用丁没有权限';
  fireEvent.click(other!);
  expect(await alertText()).toBe(independent);
  fireEvent.click(batch!);
  expect(await screen.findByText('已停用 1 条')).toBeTruthy();
  expect(alerts()).toEqual([independent, '2 条没有停用甲记录已变更乙数据库正忙']);
  fireEvent.click(batch!);
  try {
    await waitFor(() => expect(alerts()).toEqual([independent]));
  } finally {
    retry.finish();
  }
  expect(await screen.findByText('已停用 2 条')).toBeTruthy();
  expect(alerts()).toEqual([independent, '1 条没有停用乙请稍后重试']);
});

it('等待第一批时拨回的行不再发送，跳过空批次，后续保存用刚读到的记录', async () => {
  const first = pause();
  const stored = things('甲', '乙', '丙', '丁', '戊');
  const save = vi.fn(async (rows: Thing[], _on: boolean) => {
    if (rows[0]?.name === '甲') await first.done;
  });
  renderPage(<List stored={stored} save={save} atOnce={2} />);
  press('全部停用');
  await vi.waitFor(() => expect(save).toHaveBeenCalledOnce());
  flip('丙');
  flip('丁');
  stored[4] = { ...stored[4]!, name: '戊改名' };
  press('重新读取');
  first.finish();
  await settled();
  expect(shown()).toEqual([false, false, true, true, false]);
  expect(save.mock.calls.map(([rows, on]) => [rows.map(({ name }) => name), on])).toEqual([
    [['甲', '乙'], false],
    [['戊改名'], false],
  ]);
  expect(await screen.findByText('已停用 3 条')).toBeTruthy();
});

it('启用已提交，排队的停用失败，回到启用并执行启用后的回调', async () => {
  const first = pause();
  const stored = [{ id: 1, name: '甲', on: false }];
  const onSaved = vi.fn();
  const save = vi.fn(async (_rows: Thing[], on: boolean) => {
    if (!on) throw new Error('数据库正忙');
    await first.done;
  });
  renderPage(<List stored={stored} save={save} onSaved={onSaved} />);
  flip('甲');
  await vi.waitFor(() => expect(save).toHaveBeenCalledOnce());
  flip('甲');
  first.finish();
  expect(await alertText()).toContain('没有停用：数据库正忙');
  expect(shown()).toEqual([true]);
  expect(onSaved).toHaveBeenCalledExactlyOnceWith(stored, true);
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

it('两次批量操作共用回执时退出登录，后续批次不发送，也不运行保存回调', async () => {
  const first = pause();
  const onSaved = vi.fn();
  const save = vi.fn(() => first.done);
  renderPage(<List stored={things('甲', '乙')} save={save} atOnce={1} onSaved={onSaved} />);
  press('全部停用');
  await vi.waitFor(() => expect(save).toHaveBeenCalledOnce());
  press('全部停用');
  await act(async () => {
    clearAuthSession();
    first.finish();
    await inTurn(async () => {});
  });
  expect(save).toHaveBeenCalledOnce();
  expect(onSaved).not.toHaveBeenCalled();
  expect(screen.queryByText(/已停用/)).toBeNull();
  expect(screen.queryByRole('alert')).toBeNull();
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

it.each(['完成', '取消', '回执不明'])('501 条路由分批保存，第一批%s后只确认有回执的记录', async mode => {
  const rows = things(...Array.from({ length: 501 }, (_, i) => String(i + 1)));
  const stop = new AbortController();
  const save = vi.fn(async (part: Thing[]) => {
    if (mode === '回执不明') throw new Error('无法确认写入结果');
    if (mode === '取消') stop.abort();
    return part.length === 500 ? [{ id: 2, message: '路由不存在' }] : [];
  });
  const { result } = renderHook(() => useSwitches<Thing>({
    rows, view: '', domains: [], atOnce: 500, stopOnError: true,
    isOn: row => row.on, turn: (row, on) => ({ ...row, on }), nameOf: row => row.name, save,
  }));
  await act(async () => {
    const { done, failed } = await result.current.setAll(rows, false, stop.signal);
    expect(done).toHaveLength(mode === '完成' ? 500 : mode === '取消' ? 499 : 0);
    expect(failed).toHaveLength(501 - done.length);
    if (mode !== '回执不明') expect(failed[0]?.row.id).toBe(2);
    if (mode !== '完成') expect(failed.at(-1)).toMatchObject({ row: { id: 501 }, error: expect.stringContaining('尚未提交') });
  });
  expect(save.mock.calls.map(([part]) => part.map(row => row.id))).toEqual([
    rows.slice(0, 500).map(row => row.id), ...(mode === '完成' ? [[501]] : []),
  ]);
});
