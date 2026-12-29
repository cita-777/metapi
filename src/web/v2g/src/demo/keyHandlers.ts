import { http, HttpResponse } from 'msw';
import { getAuthSession, isCurrentAuthSession } from '../../../authSession';
import * as contracts from '../../../../shared/keyAdminContracts';
import type { DemoDataset } from './dataset';
import { placeholderToken, tokenGroups } from './credentials';
import { downstreamKeyValue, keySummary, keyTrend } from './usageStats';

const headers = { 'Cache-Control': 'no-store' };
const rpc = (data: unknown) => HttpResponse.json({ result: { data } }, { headers });
const reject = (status: number, message = '请求参数无效') =>
  HttpResponse.json({ error: { message, data: { httpStatus: status, reason: 'demo' } } }, { status, headers });
function inputOf(request: Request): unknown {
  try {
    return JSON.parse(new URL(request.url).searchParams.get('input') ?? '{}');
  } catch {
    return null;
  }
}

async function readCommand(request: Request) {
  const session = getAuthSession();
  if (!session.token || request.headers.get('authorization') !== 'Bearer ' + session.token) return;
  const body = await request.json().catch(() => null);
  return isCurrentAuthSession(session) ? body : undefined;
}

export function keyHandlers(dataset: DemoDataset, origin: string) {
  let copy: { generation: number; items: ReturnType<DemoDataset['keys']> } | undefined;
  const keys = () => {
    const { generation } = getAuthSession();
    if (copy?.generation !== generation) copy = { generation, items: structuredClone(dataset.keys()) };
    return copy.items;
  };
  const at = (path: string) => origin + '/api/trpc/' + path;
  return [
    http.get(at('accountTokens.list'), ({ request }) => {
      const parsed = contracts.accountTokenListSchema.safeParse(inputOf(request));
      if (!parsed.success) return reject(400);
      const { accountId } = parsed.data;
      return rpc(accountId ? dataset.tokens.filter(token => token.accountId === accountId) : dataset.tokens);
    }),
    http.get(at('accountTokens.groups'), ({ request }) => {
      const parsed = contracts.tokenOwnerSchema.safeParse(inputOf(request));
      if (!parsed.success) return reject(400);
      const input = parsed.data;
      const account = dataset.accounts.find(row => row.id === input.accountId);
      if (!account) return reject(404);
      if (account.identityRevision !== input.expectedIdentityRevision) return reject(409);
      const groups = tokenGroups(dataset.tokens, account);
      return groups ? rpc(groups) : reject(400, '该连接不支持拉取账号令牌分组');
    }),
    http.post(at('accountTokens.readSecret'), async ({ request }) => {
      const body = await readCommand(request);
      if (body === undefined) return reject(401);
      const parsed = contracts.accountTokenTargetSchema.safeParse(body);
      if (!parsed.success) return reject(400);
      const input = parsed.data;
      const token = dataset.tokens.find(item => item.id === input.id);
      if (!token) return reject(404);
      if (token.valueStatus !== 'ready' || token.accountId !== input.accountId || token.revision !== input.expectedRevision
        || token.account.identityRevision !== input.expectedIdentityRevision) return reject(409);
      return rpc({ id: token.id, value: placeholderToken(token.id) });
    }),
    http.get(at('downstreamKeys.list'), () => rpc(keys())),
    http.post(at('downstreamKeys.batch'), async ({ request }) => {
      // 读取正文时可能重新登录，只能写入收到请求时的副本。
      const rows = keys();
      const body = await readCommand(request);
      if (body === undefined) return reject(401);
      const parsed = contracts.downstreamKeyBatchSchema.safeParse(body);
      if (!parsed.success) return reject(400);
      const input = parsed.data;
      const outcomes = [...new Set(input.ids)].map((id): contracts.KeyBatchOutcome => {
        const index = rows.findIndex(row => row.id === id);
        const key = rows[index];
        if (!key) return { id, status: 'failed', code: 'not_found', message: '记录不存在' };
        if (input.action === 'delete') rows.splice(index, 1);
        else {
          const next = { ...key };
          if (input.action === 'resetUsage') {
            next.usedCost = 0;
            next.usedRequests = 0;
          } else if (input.action === 'updateMetadata') {
            if (input.groupOperation === 'set') next.groupName = input.groupName!;
            if (input.groupOperation === 'clear') next.groupName = null;
            const tags = new Map(key.tags.map(tag => [tag.toLowerCase(), tag]));
            const incoming = new Map<string, string>();
            for (const tag of input.tags ?? []) if (!incoming.has(tag.toLowerCase())) incoming.set(tag.toLowerCase(), tag);
            for (const [name, tag] of incoming) tags.set(name, tag);
            if (tags.size > 20) return { id, status: 'failed', code: 'tag_limit', message: '追加后每个密钥最多保留 20 个标签' };
            next.tags = [...tags.values()];
          } else next.enabled = input.action === 'enable';
          if (JSON.stringify(key) === JSON.stringify(next)) return { id, status: 'unchanged' };
          rows[index] = { ...next, updatedAt: dataset.clock.iso(dataset.now) };
        }
        return { id, status: 'updated' };
      });
      return rpc({ outcomes });
    }),
    http.get(at('downstreamKeys.summary'), ({ request }) => {
      const parsed = contracts.keySummaryInput.safeParse(inputOf(request));
      if (!parsed.success) return reject(400);
      const { range } = parsed.data;
      return rpc(keySummary(keys(), dataset.logs(), range, dataset.now));
    }),
    http.post(at('downstreamKeys.readSecret'), async ({ request }) => {
      const body = await readCommand(request);
      if (body === undefined) return reject(401);
      const parsed = contracts.downstreamKeyTargetSchema.safeParse(body);
      if (!parsed.success) return reject(400);
      const { id } = parsed.data;
      const key = keys().find(row => row.id === id);
      return key ? rpc(downstreamKeyValue(key)) : reject(404);
    }),
    http.get(at('downstreamKeys.trend'), ({ request }) => {
      const parsed = contracts.keyTrendInput.safeParse(inputOf(request));
      if (!parsed.success) return reject(400);
      const { id, range, timeZone } = parsed.data;
      const key = keys().find(row => row.id === id);
      return key ? rpc(keyTrend(key, dataset.logs(), range, timeZone, dataset.clock)) : reject(404);
    }),
  ];
}
