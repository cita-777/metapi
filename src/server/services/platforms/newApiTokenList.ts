import type { RequestInit } from 'undici';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { asTrimmedString, isRecord } from '../../shared/values.js';
import { collectKeyPages, readPanelKeyId } from './keyPagination.js';
import {
  newApiTokenState,
  normalizeNewApiTokenKey,
  readNewApiTokenPage,
  type PanelKey,
} from './newApiProtocol.js';

const TOKEN_PAGE_SIZE = 100;
export type NewApiPanelRequest = (path: string, options?: RequestInit) => Promise<unknown>;
export type NewApiTokenQuery = 'all' | 'preferred' | { targetKey: string };

// 读取完整值失败时仍可同步打码占位，但不能据此推断某个 Key 已不存在。
async function revealPageKeys(request: NewApiPanelRequest, items: PanelKey[]) {
  const masked = items.flatMap((item) => {
    const id = readPanelKeyId(item.id);
    return id && isMaskedTokenValue(asTrimmedString(item.key)) ? [{ id, item }] : [];
  });
  for (let start = 0; start < masked.length; start += TOKEN_PAGE_SIZE) {
    const batch = masked.slice(start, start + TOKEN_PAGE_SIZE);
    const reply = await request('/api/token/batch/keys', {
      method: 'POST',
      body: JSON.stringify({ ids: batch.map(({ id }) => id) }),
    }).catch(() => null);
    if (!isRecord(reply) || reply.success !== true || !isRecord(reply.data) || !isRecord(reply.data.keys)) return;
    for (const { id, item } of batch) {
      const key = asTrimmedString(reply.data.keys[String(id)]);
      if (key) item.key = key;
    }
  }
}

/** 首次请求失败可尝试站点的其他认证方式。成功读到一页后必须沿用同一凭据。 */
export async function readNewApiTokenList(request: NewApiPanelRequest, query: NewApiTokenQuery) {
  let started = false;
  let confirmed = true;
  let targetId: number | undefined;
  try {
    const { items, completeInOnePage } = await collectKeyPages<PanelKey>({
      firstPage: 0,
      pageSize: TOKEN_PAGE_SIZE,
      async read(page) {
        const reply = await request(`/api/token/?p=${page}&size=${TOKEN_PAGE_SIZE}`).catch(() => null);
        const parsed = readNewApiTokenPage(reply);
        if (!parsed) throw new Error('站点未返回完整令牌列表，请检查会话和读取权限');
        started = true;
        confirmed &&= parsed.success;
        await revealPageKeys(request, parsed.items);
        return parsed;
      },
      identity(item) {
        const id = readPanelKeyId(item.id);
        const key = normalizeNewApiTokenKey(item.key);
        return id ?? (key && !isMaskedTokenValue(key) ? `key:${key}` : undefined);
      },
      stopAt(item) {
        if (query === 'all') return false;
        const key = normalizeNewApiTokenKey(item.key);
        if (!key || isMaskedTokenValue(key)) {
          confirmed = false;
          return false;
        }
        if (query === 'preferred') return newApiTokenState(item).enabled === true;
        const id = readPanelKeyId(item.id);
        if (!id) confirmed = false;
        if (key === query.targetKey) targetId = id;
        return targetId !== undefined;
      },
    });
    return { items, targetId, confirmedAbsent: completeInOnePage && confirmed && !targetId, request };
  } catch (error) {
    if (started) throw error;
    return null;
  }
}
