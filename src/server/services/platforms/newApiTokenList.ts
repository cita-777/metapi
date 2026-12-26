import type { RequestInit } from 'undici';
import { isMaskedTokenValue } from '../../shared/maskedToken.js';
import { asTrimmedString, isRecord } from '../../shared/values.js';
import { collectKeyPages, readPanelKeyId } from './keyPagination.js';
import {
  isMissingNewApiEndpoint,
  newApiTokenState,
  type NewApiResponse,
  normalizeNewApiTokenKey,
  readNewApiTokenPage,
  requiresNewApiVerification,
  type PanelKey,
} from './newApiProtocol.js';

const TOKEN_PAGE_SIZE = 100;
export type NewApiPanelRequest = (path: string, options?: RequestInit) => Promise<NewApiResponse>;
export type NewApiTokenQuery = 'all' | 'preferred' | { targetKey: string };

type RevealMode = 'batch' | 'POST' | 'GET' | 'stopped';

function revealedData(reply: NewApiResponse) {
  const { status, data } = reply;
  if (status < 200 || status >= 300 || !isRecord(data) || data.success !== true) return null;
  return requiresNewApiVerification(data) || requiresNewApiVerification(data.data) ? null : data.data;
}

// 探测结果只在本次清单内跨页复用。逐条串行读取，失败后不再发出补全请求。
async function revealPageKeys(request: NewApiPanelRequest, items: PanelKey[], mode: RevealMode): Promise<RevealMode> {
  if (mode === 'stopped') return mode;
  const masked = items.flatMap((item) => {
    const id = readPanelKeyId(item.id);
    return id && isMaskedTokenValue(asTrimmedString(item.key)) ? [{ id, item }] : [];
  });
  for (let start = 0; start < masked.length; start += TOKEN_PAGE_SIZE) {
    const batch = masked.slice(start, start + TOKEN_PAGE_SIZE);
    if (mode === 'batch') {
      const path = '/api/token/batch/keys';
      const reply = await request(path, {
        method: 'POST',
        body: JSON.stringify({ ids: batch.map(({ id }) => id) }),
      });
      if (isMissingNewApiEndpoint(reply, path)) {
        mode = 'POST';
      } else {
        const data = revealedData(reply);
        if (!isRecord(data) || !isRecord(data.keys)) return 'stopped';
        for (const { id, item } of batch) {
          const key = asTrimmedString(data.keys[String(id)]);
          if (key && !isMaskedTokenValue(key)) item.key = key;
        }
        continue;
      }
    }
    for (const { id, item } of batch) {
      const path = `/api/token/${id}/key`;
      let reply = await request(path, { method: mode });
      if (mode === 'POST' && isMissingNewApiEndpoint(reply, path)) {
        mode = 'GET';
        reply = await request(path, { method: mode });
      }
      const data = revealedData(reply);
      if (isRecord(data) && data.id !== undefined && readPanelKeyId(data.id) !== id) return 'stopped';
      const key = asTrimmedString(isRecord(data) ? data.key : data);
      if (!key || isMaskedTokenValue(key)) return 'stopped';
      item.key = key;
    }
  }
  return mode;
}

/** 首次请求失败可尝试站点的其他认证方式。成功读到一页后必须沿用同一凭据。 */
export async function readNewApiTokenList(request: NewApiPanelRequest, query: NewApiTokenQuery) {
  let revealMode: RevealMode = 'batch';
  let started = false;
  let confirmed = true;
  let targetId: number | undefined;
  try {
    const { items, completeInOnePage } = await collectKeyPages<PanelKey>({
      firstPage: 0,
      pageSize: TOKEN_PAGE_SIZE,
      async read(page) {
        const reply = await request(`/api/token/?p=${page}&size=${TOKEN_PAGE_SIZE}`).catch(() => null);
        const parsed = reply && reply.status >= 200 && reply.status < 300 && readNewApiTokenPage(reply.data);
        if (!parsed) throw new Error('站点未返回完整令牌列表，请检查会话和读取权限');
        started = true;
        confirmed &&= parsed.success;
        revealMode = await revealPageKeys(request, parsed.items, revealMode).catch(() => 'stopped' as const);
        return parsed;
      },
      identity(item) {
        const id = readPanelKeyId(item.id);
        const key = normalizeNewApiTokenKey(item.key);
        return id ?? (key && !isMaskedTokenValue(key) ? `key:${key}` : undefined);
      },
      stopAt(item) {
        const key = normalizeNewApiTokenKey(item.key);
        if (!key || isMaskedTokenValue(key)) {
          confirmed = false;
          return false;
        }
        if (query === 'preferred') return newApiTokenState(item).enabled === true;
        const id = readPanelKeyId(item.id);
        if (!id) confirmed = false;
        if (query === 'all') return false;
        if (key === query.targetKey) targetId = id;
        return targetId !== undefined;
      },
    });
    return { items, targetId, canConfirmAbsence: completeInOnePage && confirmed, request };
  } catch (error) {
    if (started) throw error;
    return null;
  }
}
