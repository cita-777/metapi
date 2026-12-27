// @vitest-environment jsdom
import { expect, it, vi } from 'vitest';
import { pause } from '@/testing/pause';
import { inTurn } from './inTurn';

it('一次只做一件；读取这类慢的事，后来的保存排在它前面', async () => {
  const done: string[] = [];
  const first = pause();
  const all = [
    inTurn(async () => {
      await first.done;
      done.push('保存一');
    }),
    inTurn(async () => void done.push('读取'), { behind: true }),
    inTurn(async () => void done.push('保存二')),
  ];
  await Promise.resolve();
  expect(done).toEqual([]);
  first.finish();
  await Promise.all(all);
  expect(done).toEqual(['保存一', '保存二', '读取']);
});

it('一件没做成，原因只交给它自己，后面的照常做', async () => {
  const failed = inTurn(() => Promise.reject(new Error('数据库正忙')));
  const next = inTurn(async () => '做完');
  await expect(failed).rejects.toThrow('数据库正忙');
  await expect(next).resolves.toBe('做完');
});

it('还有改动没保存完时，关标签页先问一声；只剩读取时不问', async () => {
  const asks = () => !window.dispatchEvent(new Event('beforeunload', { cancelable: true }));
  const save = pause();
  const read = pause();
  const saving = inTurn(() => save.done);
  const reading = inTurn(() => read.done, { behind: true });
  expect(asks()).toBe(true);
  save.finish();
  await saving;
  await vi.waitFor(() => expect(asks()).toBe(false));
  read.finish();
  await reading;
});
