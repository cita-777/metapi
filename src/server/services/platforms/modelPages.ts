import { asTrimmedString, isRecord } from '../../shared/values.js';

export type ModelPageCursor = 'after' | 'after_id' | 'pageToken';

/** 失败响应也可能带有模型数组。兼容端点可以省略 success，但明确失败时不可发布数据。 */
export function assertModelResponseSuccess(payload: unknown): void {
  if (isRecord(payload) && payload.success === false) throw new Error('模型获取失败');
}

/**
 * 翻页只替换当前请求的游标，保留端点、查询参数和凭据范围。
 * 一页失败时不返回前半份目录，调用方只在完整读取后发布缓存。
 */
export async function collectModelPages(
  url: string,
  first: unknown,
  cursor: ModelPageCursor,
  read: (url: string) => Promise<unknown>,
): Promise<unknown> {
  const prop = cursor === 'pageToken' ? 'models' : 'data';
  const seen = new Set<string>();
  const entries: unknown[] = [];
  let page = first;
  for (let index = 0; index < 100; index++) {
    assertModelResponseSuccess(page);
    if (!isRecord(page) || !Array.isArray(page[prop])) {
      if (index === 0) return first;
      throw new Error('后续模型列表格式无效');
    }
    const rows = page[prop];
    const next = cursor === 'pageToken' ? asTrimmedString(page.nextPageToken)
      : page.has_more === true ? asTrimmedString(page.last_id) : '';
    if (cursor !== 'pageToken' && page.has_more === true && !next) {
      throw new Error('上游声明还有模型但未提供分页游标');
    }
    if (index === 0 && !next) return first;
    for (const row of rows) entries.push(row);
    if (!next) return { ...page, [prop]: entries };
    if (!rows.length || seen.has(next)) throw new Error('上游模型列表分页未前进');
    if (index === 99) break;
    seen.add(next);
    const target = new URL(url);
    target.searchParams.set(cursor, next);
    page = await read(target.href);
  }
  throw new Error('上游模型列表超出分页上限');
}
