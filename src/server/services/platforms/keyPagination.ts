import { parseFiniteNumber } from '../../shared/numbers.js';

type KeyPage<T> = {
  items: T[];
  page?: unknown;
  pageSize?: unknown;
  total?: unknown;
  pages?: unknown;
  totalIsLowerBound?: boolean;
};

/** 上游 Key 的编号用于写操作，拒绝带前缀、指数和小数的字符串。 */
export function readPanelKeyId(value: unknown): number | undefined {
  if (typeof value === 'string' && !/^\d+$/.test(value.trim())) return undefined;
  const id = parseFiniteNumber(value);
  return id !== undefined && Number.isSafeInteger(id) && id > 0 ? id : undefined;
}

function keyPageInteger(value: unknown, min: number): number | undefined {
  if (value === undefined) return undefined;
  const n = parseFiniteNumber(value);
  if (n === undefined || !Number.isSafeInteger(n) || n < min) throw new Error('上游令牌列表的分页信息无效');
  return n;
}

/** 偏移分页期间记录可能跨页移动。只有单次响应覆盖整份清单，才能用未命中确认缺失。 */
export async function collectKeyPages<T>(options: {
  firstPage: 0 | 1;
  pageSize: number;
  read(page: number): Promise<KeyPage<T>>;
  identity(item: T): string | number | undefined;
  stopAt?(item: T): boolean;
}): Promise<{ items: T[]; completeInOnePage: boolean }> {
  const values: T[] = [];
  const seen = new Set<string>();
  let requested: number = options.firstPage;
  let first = options.firstPage;
  let expectedTotal: number | undefined;
  let expectedPages: number | undefined;
  let size = options.pageSize;
  for (let index = 0; index < 1000; index++) {
    const data = await options.read(requested);
    const page = keyPageInteger(data.page, 0) ?? requested;
    // New API 把 p=0 规范为第 1 页，此后应请求第 2 页。
    if (index === 0 && requested === 0 && page === 1) first = 1;
    if (page !== first + index) throw new Error('上游令牌列表页码未按预期前进');
    size = keyPageInteger(data.pageSize, 1) ?? size;
    const total = data.totalIsLowerBound ? undefined : keyPageInteger(data.total, 0);
    const pages = data.totalIsLowerBound ? undefined : keyPageInteger(data.pages, 0);
    if ((total !== undefined && expectedTotal !== undefined && total !== expectedTotal)
      || (pages !== undefined && expectedPages !== undefined && pages !== expectedPages)) {
      throw new Error('分页期间上游令牌数量变化，请重新同步');
    }
    expectedTotal ??= total;
    expectedPages ??= pages;
    let matchedAt: number | undefined;
    let madeProgress = false;
    for (const item of data.items) {
      const id = options.identity(item);
      if (id !== undefined) {
        const key = String(id);
        if (seen.has(key)) throw new Error('上游令牌列表出现重复记录');
        seen.add(key);
        madeProgress = true;
      }
      values.push(item);
      if (matchedAt === undefined && options.stopAt?.(item)) matchedAt = values.length;
    }
    const count = index + 1;
    const hasMoreByTotal = expectedTotal === undefined ? undefined : values.length < expectedTotal;
    const hasMoreByPages = expectedPages === undefined ? undefined : count < expectedPages;
    if ((expectedTotal !== undefined && values.length > expectedTotal)
      || (expectedPages === 0 && values.length > 0)
      || (hasMoreByTotal !== undefined && hasMoreByPages !== undefined && hasMoreByTotal !== hasMoreByPages)) {
      throw new Error('上游令牌分页与总数不一致');
    }
    // 命中后可以省去下一页，但当前页仍可能有重复编号或与总数矛盾。
    if (matchedAt !== undefined) return { items: values.slice(0, matchedAt), completeInOnePage: false };
    const more = hasMoreByTotal ?? hasMoreByPages ?? (data.totalIsLowerBound || data.items.length >= size);
    if (!more) return { items: values, completeInOnePage: index === 0 };
    if (!madeProgress) {
      throw new Error('上游令牌列表未能完整读取');
    }
    requested = page + 1;
  }
  throw new Error('上游令牌列表超出分页上限');
}
