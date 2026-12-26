export type SortMode = 'custom' | 'balance-desc' | 'balance-asc';

type SortableBase = {
  id: number;
  isPinned?: boolean | null;
  sortOrder?: number | null;
};

function orderOf(item: SortableBase): number {
  return Number.isFinite(item.sortOrder) ? Number(item.sortOrder) : Number.MAX_SAFE_INTEGER;
}

export function sortItemsForDisplay<T extends SortableBase>(
  items: T[],
  mode: SortMode,
  getBalance: (item: T) => number,
): T[] {
  const list = [...items];
  const customComparator = (a: T, b: T) => {
    const aPinned = a.isPinned ? 1 : 0;
    const bPinned = b.isPinned ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;

    const aOrder = orderOf(a);
    const bOrder = orderOf(b);
    if (aOrder !== bOrder) return aOrder - bOrder;
    return a.id - b.id;
  };

  if (mode === 'custom') {
    return list.sort(customComparator);
  }

  return list.sort((a, b) => {
    const aPinned = a.isPinned ? 1 : 0;
    const bPinned = b.isPinned ? 1 : 0;
    if (aPinned !== bPinned) return bPinned - aPinned;

    const aBalance = Number.isFinite(getBalance(a)) ? getBalance(a) : 0;
    const bBalance = Number.isFinite(getBalance(b)) ? getBalance(b) : 0;
    if (aBalance !== bBalance) {
      return mode === 'balance-desc' ? bBalance - aBalance : aBalance - bBalance;
    }

    return customComparator(a, b);
  });
}

export function buildCustomReorderUpdates<T extends SortableBase>(
  items: T[],
  targetId: number,
  direction: 'up' | 'down',
  visibleIds?: number[],
): Array<{ id: number; sortOrder: number }> {
  const sorted = sortItemsForDisplay(items, 'custom', () => 0);
  const target = sorted.find((item) => item.id === targetId);
  if (!target) return [];

  const targetPinned = !!target.isPinned;
  const group = sorted.filter((item) => !!item.isPinned === targetPinned);
  const editable = new Set(visibleIds ?? group.map((item) => item.id));
  const visibleGroup = group.filter((item) => editable.has(item.id));
  const visibleIndex = visibleGroup.findIndex((item) => item.id === targetId);
  if (visibleIndex < 0) return [];

  const swapVisibleIndex = direction === 'up' ? visibleIndex - 1 : visibleIndex + 1;
  if (swapVisibleIndex < 0 || swapVisibleIndex >= visibleGroup.length) return [];
  const index = group.findIndex((item) => item.id === targetId);
  const swapIndex = group.findIndex((item) => item.id === visibleGroup[swapVisibleIndex].id);

  const next = [...group];
  const temp = next[index];
  next[index] = next[swapIndex];
  next[swapIndex] = temp;

  // 同号时按 id 升序。先从右侧固定项倒推每个位置的上限，再尽量复用原位置的排序号。
  const assign = (writable: Set<number>) => {
    const ceilings: number[] = [];
    let ceiling = Number.MAX_SAFE_INTEGER;
    for (let i = next.length - 1; i >= 0; i--) {
      const item = next[i];
      if (i + 1 < next.length && item.id > next[i + 1].id) ceiling -= 1;
      if (writable.has(item.id)) {
        ceiling = Math.min(ceiling, 2_147_483_647); // MySQL / PostgreSQL 的 sort_order 为有符号整数。
      } else {
        if (orderOf(item) > ceiling) return null;
        ceiling = orderOf(item);
      }
      ceilings[i] = ceiling;
    }

    const updates: Array<{ id: number; sortOrder: number }> = [];
    let floor = 0;
    for (let i = 0; i < next.length; i++) {
      const item = next[i];
      if (i > 0 && next[i - 1].id > item.id) floor += 1;
      if (floor > ceilings[i]) return null;
      const sortOrder = writable.has(item.id)
        ? Math.min(ceilings[i], Math.max(floor, group[i].sortOrder ?? i))
        : ceilings[i];
      if (!Number.isSafeInteger(sortOrder)) return null;
      if (sortOrder !== orderOf(item)) updates.push({ id: item.id, sortOrder });
      floor = sortOrder;
    }
    return updates;
  };

  // 重复值有时需要相邻可写项一起让位。固定行之间没有合法位置时不发送部分更新。
  return assign(new Set([targetId, group[swapIndex].id])) ?? assign(editable) ?? [];
}
