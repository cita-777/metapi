import { describe, expect, it } from 'vitest';
import { buildCustomReorderUpdates, sortItemsForDisplay, type SortMode } from './listSorting.js';

type Item = {
  id: number;
  isPinned?: boolean | null;
  sortOrder?: number | null;
  balance?: number | null;
};

function ids(items: Item[]): number[] {
  return items.map((item) => item.id);
}

describe('sortItemsForDisplay', () => {
  const base: Item[] = [
    { id: 1, isPinned: false, sortOrder: 2, balance: 5 },
    { id: 2, isPinned: true, sortOrder: 1, balance: 1 },
    { id: 3, isPinned: false, sortOrder: 0, balance: 20 },
    { id: 4, isPinned: true, sortOrder: 0, balance: 10 },
  ];

  it('keeps pinned items first in custom mode', () => {
    const mode: SortMode = 'custom';
    const sorted = sortItemsForDisplay(base, mode, (item) => item.balance || 0);
    expect(ids(sorted)).toEqual([4, 2, 3, 1]);
  });

  it('sorts by balance desc while keeping pinned items first', () => {
    const sorted = sortItemsForDisplay(base, 'balance-desc', (item) => item.balance || 0);
    expect(ids(sorted)).toEqual([4, 2, 3, 1]);
  });

  it('sorts by balance asc while keeping pinned items first', () => {
    const sorted = sortItemsForDisplay(base, 'balance-asc', (item) => item.balance || 0);
    expect(ids(sorted)).toEqual([2, 4, 1, 3]);
  });
});

describe('buildCustomReorderUpdates', () => {
  const list: Item[] = [
    { id: 10, isPinned: true, sortOrder: 0 },
    { id: 11, isPinned: true, sortOrder: 1 },
    { id: 20, isPinned: false, sortOrder: 0 },
    { id: 21, isPinned: false, sortOrder: 1 },
  ];

  it('reorders only inside the same pinned group', () => {
    const updates = buildCustomReorderUpdates(list, 20, 'up');
    // First unpinned item cannot move above pinned group.
    expect(updates).toEqual([]);
  });

  it('returns normalized sortOrder updates after moving down', () => {
    const updates = buildCustomReorderUpdates(list, 20, 'down');
    expect(updates).toEqual([
      { id: 21, sortOrder: 0 },
      { id: 20, sortOrder: 1 },
    ]);
  });

  it('moves across the next visible item while preserving hidden item positions', () => {
    const updates = buildCustomReorderUpdates([
      { id: 1, sortOrder: 0 },
      { id: 2, sortOrder: 1 },
      { id: 3, sortOrder: 2 },
    ], 1, 'down', [1, 3]);
    expect(updates).toEqual([{ id: 3, sortOrder: 0 }, { id: 1, sortOrder: 2 }]);
  });

  it.each([
    [10, 20, 30],
    [10, 10, 10],
    [10, 10, 20],
    [10, 20, 20],
  ])('保留不可写行及其他置顶组的顺序，排序号为 %i、%i、%i', (a, middle, b) => {
    const items = [
      { id: 1, sortOrder: a, isPinned: true },
      { id: 2, sortOrder: middle, isPinned: true },
      { id: 3, sortOrder: b, isPinned: true },
      { id: 4, sortOrder: 0 },
    ];
    const updates = buildCustomReorderUpdates(items, 3, 'up', [1, 3, 4]);
    expect(updates.every((item) => item.id === 1 || item.id === 3)).toBe(true);
    const saved = items.map((item) => ({ ...item, ...updates.find(({ id }) => item.id === id) }));
    expect(ids(sortItemsForDisplay(saved, 'custom', () => 0))).toEqual([3, 2, 1, 4]);
    expect(buildCustomReorderUpdates(items, 3, 'down', [1, 3, 4])).toEqual([]);
  });

  it('同一排序值的可写项仍可调整，保留无关的稀疏排序号', () => {
    const items = [{ id: 1, sortOrder: 0 }, { id: 2, sortOrder: 0 }, { id: 3, sortOrder: 0 }, { id: 4, sortOrder: 900 }];
    const updates = buildCustomReorderUpdates(items, 1, 'down');
    const saved = items.map((item) => ({ ...item, ...updates.find(({ id }) => item.id === id) }));
    expect(ids(sortItemsForDisplay(saved, 'custom', () => 0))).toEqual([2, 1, 3, 4]);
    expect(saved[3].sortOrder).toBe(900);
  });

  it('前方固定行占据最小排序号且 ID 顺序不允许交换时，不提交部分移动', () => {
    const items = [1, 2, 3].map((id) => ({ id, sortOrder: 0 }));
    expect(buildCustomReorderUpdates(items, 1, 'down', [1, 3])).toEqual([]);
    expect(buildCustomReorderUpdates(items, 2, 'down', [1, 3])).toEqual([]);
  });
});
