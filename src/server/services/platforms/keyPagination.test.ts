import { describe, expect, it } from 'vitest';
import { collectKeyPages } from './keyPagination.js';

describe('令牌分页完整性', () => {
  it('首请求由 0 规范为 1 后直接请求第 2 页，采用响应的每页数量', async () => {
    const calls: number[] = [];
    const result = await collectKeyPages({
      firstPage: 0, pageSize: 100, identity: (item: number) => item,
      read: async (page) => {
        calls.push(page);
        return { items: [page || 1], page: page || 1, total: '2', pageSize: 1 };
      },
    });
    expect(result).toEqual({ items: [1, 2], completeInOnePage: false });
    expect(calls).toEqual([0, 2]);
  });

  it('无页码的满页要继续读取直到结束', async () => {
    const calls: number[] = [];
    const result = await collectKeyPages({
      firstPage: 1, pageSize: 2, identity: (item: number) => item,
      read: async (page) => { calls.push(page); return { items: page === 1 ? [1, 2] : [] }; },
    });
    expect(result).toEqual({ items: [1, 2], completeInOnePage: false });
    expect(calls).toEqual([1, 2]);
  });

  it.each([
    { items: [1, 1], page: 1, total: 2 },
    { items: [1], page: 1, total: 0 },
    { items: [1], page: 1, total: 2, pages: 1 },
  ])('命中目标仍需校验当前页是否可信 %j', async (first) => {
    await expect(collectKeyPages({
      firstPage: 1, pageSize: 2, identity: (item: number) => item, stopAt: (item) => item === 1,
      read: async () => first,
    })).rejects.toThrow();
  });

  it('当前页命中后不请求后续页，返回值截至目标为止', async () => {
    const calls: number[] = [];
    const result = await collectKeyPages({
      firstPage: 1, pageSize: 2, identity: (item: number) => item, stopAt: (item) => item === 1,
      read: async (page) => { calls.push(page); return { items: [1, 2], page, total: 3 }; },
    });
    expect(calls).toEqual([1]);
    expect(result).toEqual({ items: [1], completeInOnePage: false });
  });

  it('单次响应能覆盖整份清单时允许确认缺失', async () => {
    const result = await collectKeyPages({
      firstPage: 1, pageSize: 1, identity: (item: number) => item, stopAt: (item) => item === 2,
      read: async () => ({ items: [1], page: 1, total: 1 }),
    });
    expect(result).toEqual({ items: [1], completeInOnePage: true });
  });

  it.each([
    { items: [1], page: 1, pages: 2 },
    { items: [1], page: 2, pages: 2 },
    { items: [], page: 2, pages: 2, total: 2 },
    { items: [2], page: 2, pages: 2, total: 3 },
    { items: [2], page: 2, pages: 'invalid' },
  ])('不能把不完整的第二页当成成功 %j', async (second) => {
    await expect(collectKeyPages({
      firstPage: 1, pageSize: 1, identity: (item: number) => item,
      read: async (page) => page === 1 ? { items: [1], page, total: 2, pages: 2 } : second,
    })).rejects.toThrow();
  });
});
