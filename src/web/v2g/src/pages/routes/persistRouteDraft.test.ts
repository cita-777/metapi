// @vitest-environment jsdom
import { rpc, receipt, updated, saved, savedChannels } from '@/testing/routeRpc';
import { expect, it } from 'vitest';
import { server, setupPageTests, reply } from '@/testing/page';
import { channel, route } from '@/testing/records';
import type { ManagedRouteChannel } from '../../../../api';
import { persistRouteDraft, projectRoutesResources } from './useRoutesResources';

setupPageTests();

const removed = channel({ id: 2, sourceModel: 'model-a' });
const kept = { ...removed, id: 1, tokenId: 7 };
const opened = (...channels: ManagedRouteChannel[]) => projectRoutesResources({
  routes: [route({ modelPattern: 'model-?', channels })],
  decisions: {},
  models: [],
}, String).routes[0]!;
const original = opened(kept, removed);
const draft = { ...original, modelId: 'model-*', channels: original.channels.slice(0, 1) };
const save = () => persistRouteDraft(draft, new AbortController().signal, original);

function serve(...channels: ManagedRouteChannel[]) {
  server.on({
    'POST /api/trpc/routes.update': saved,
    'GET /api/trpc/routes.channels': () => rpc(channels),
    'POST /api/trpc/routes.updateChannels': ({ body: { updates: [body] } }: { body: { updates: [Partial<ManagedRouteChannel> & { id: number }] } }) => {
      channels = channels.map((item) => item.id === body.id ? { ...item, tokenId: body.tokenId ?? null, manualOverride: true } : item);
      return rpc(receipt([updated(body.id)]));
    },
    'POST /api/trpc/routes.removeChannel': ({ body }: { body: { id: number } }) => {
      channels = channels.filter(({ id }) => id !== body.id);
      return rpc(receipt([updated(body.id)]));
    },
  });
  return () => channels;
}

const second = { ...removed, tokenId: 8 };
const switched = { ...draft, channels: [{ ...draft.channels[0]!, tokenId: 8 }] };
const switchToken = () => persistRouteDraft(switched, new AbortController().signal, opened(kept, second));

const update = 'POST /api/trpc/routes.update';
const list = 'GET /api/trpc/routes.list';
const version = '2026-01-02T00:00:00.000Z';
const written = route({ modelPattern: draft.modelId, channels: [kept, removed], updatedAt: version });

async function loseReceipt(before = original, submitted = draft) {
  const progress = {};
  const attempt = (next = submitted) => persistRouteDraft(next, new AbortController().signal, before, undefined, progress);
  server.on({ [update]: rpc(receipt([updated(Number(before.id))])) });
  await expect(attempt()).rejects.toThrow('无法确认写入结果');
  expect(server.writes()).toEqual([update]);
  expect(server.requests(list)).toEqual([]);
  expect(server.requests('GET /api/trpc/routes.channels')).toEqual([]);
  return attempt;
}

it('回执缺少版本后，重试回读失败不会写入，之后核对到原提交才续存通道', async () => {
  serve(kept, removed);
  const retry = await loseReceipt();
  server.on({ [list]: reply(503) });
  await expect(retry()).rejects.toThrow(/核对/);
  expect(server.writes()).toEqual([update]);
  server.on({ [list]: rpc([written]) });
  await expect(retry()).resolves.toBe(1);
  expect(server.writes()).toEqual([update, 'POST /api/trpc/routes.removeChannel']);
});

it('只改通道时丢失主写回执，路由配置和原版本均相同才能续存', async () => {
  serve(kept, removed);
  const retry = await loseReceipt(original, { ...draft, modelId: original.modelId });
  const row = { ...written, modelPattern: original.modelId };
  server.on({ [list]: rpc([row]) });
  await expect(retry()).rejects.toThrow('路由已变更');
  server.on({ [list]: rpc([{ ...row, updatedAt: original.updatedAt }]) });
  await expect(retry()).resolves.toBe(1);
  expect(server.writes()).toEqual([update, 'POST /api/trpc/routes.removeChannel']);
});

it('仍用默认策略的合并路由只换来源顺序，不能把他人推进的版本当作策略联动', async () => {
  const before = { ...original, routeMode: 'explicit_group' as const, modelId: 'group', name: 'group', sourceRouteIds: [3, 4] };
  const retry = await loseReceipt(before, { ...before, sourceRouteIds: [4, 3] });
  const row = route({ routeMode: 'explicit_group', modelPattern: 'group', displayName: 'group', sourceRouteIds: [3, 4], updatedAt: version });
  server.on({ [list]: rpc([row]) });
  await expect(retry()).rejects.toThrow('路由已变更');
  expect(server.writes()).toEqual([update]);
});

it.each([
  ['其他路由', [{ ...written, id: 2 }]],
  ['重复编号', [written, written]],
  ['版本没有推进', [{ ...written, updatedAt: original.updatedAt }]],
  ['原配置但版本已推进', [{ ...written, modelPattern: original.modelId }]],
  ['原版本但配置已被停用', [{ ...written, modelPattern: original.modelId, updatedAt: original.updatedAt, enabled: false }]],
  ['更早的版本', [{ ...written, updatedAt: '2025-01-01 00:00:00' }]],
  ['没有版本', [{ ...written, updatedAt: null }]],
  ['模式不同', [{ ...written, routeMode: 'explicit_group' }]],
  ['只有新草稿匹配', [{ ...written, displayName: 'other' }]],
  ['已被停用', [{ ...written, enabled: false }]],
] as const)('回执缺失后读到%s，不能采纳版本或提交新草稿', async (_, rows) => {
  const retry = await loseReceipt();
  server.on({ [list]: rpc(rows) });
  await expect(retry({ ...draft, name: 'other' })).rejects.toThrow(/路由不存在|路由已变更/);
  expect(server.writes()).toEqual([update]);
});

it('核对合并路由时使用新对外名和来源集合，忽略等效的预设与空图标表示', async () => {
  const before = { ...original, routeMode: 'explicit_group' as const, modelId: 'old', name: 'old', sourceRouteIds: [3, 4] };
  const submitted = { ...before, name: ' group ', preset: 'balanced' as const, displayIcon: undefined };
  const retry = await loseReceipt(before, submitted);
  const group = route({ routeMode: 'explicit_group', modelPattern: 'group', displayName: 'group', updatedAt: version });
  server.on({ [list]: rpc([{ ...group, sourceRouteIds: [3, 5] }]) });
  await expect(retry()).rejects.toThrow(/路由已变更/);
  server.on({ [list]: rpc([{ ...group, sourceRouteIds: [4, 3] }]) });
  await expect(retry({ ...submitted, preset: undefined, displayIcon: null })).resolves.toBe(1);
  expect(server.writes()).toEqual([update]);
});

it.each([
  rpc({ ...receipt([{ id: 1, write: 'failed', reason: 'routeChanged', sync: 'notRequired' }]), updatedAt: null }),
  reply(409, { message: '路由已变更' }),
])('明确拒绝后不能把其他人写入的相同配置当作成功回执', async rejection => {
  const progress = {};
  server.on({ [update]: rejection, [list]: rpc([written]) });
  for (let i = 0; i < 2; i++) {
    await expect(persistRouteDraft(draft, new AbortController().signal, original, undefined, progress)).rejects.toThrow('路由已变更');
  }
  expect(server.requests(update).map(({ body }) => body)).toMatchObject([
    { expectedUpdatedAt: original.updatedAt }, { expectedUpdatedAt: original.updatedAt },
  ]);
  expect(server.writes()).toEqual([update, update]);
});

it('明确拒绝后又遇到超时，仍按上次部分保存的版本和配置核对', async () => {
  const progress = {};
  const attempt = (name: string) => persistRouteDraft({ ...draft, name }, new AbortController().signal, original, undefined, progress);
  serve(kept, removed);
  const remove = 'POST /api/trpc/routes.removeChannel';
  server.on({ [remove]: reply(409, { message: '暂时无法移除' }) });
  await expect(attempt('A')).rejects.toThrow('已保存部分配置');
  server.on({ [update]: rpc({ ...receipt([{ id: 1, write: 'failed', reason: 'missingModelPattern', sync: 'notRequired' }]), updatedAt: null }) });
  await expect(attempt('B')).rejects.toThrow('请填写模型匹配规则');
  server.on({ [update]: reply(504, { message: '请求超时' }) });
  await expect(attempt('C')).rejects.toThrow('请求超时');
  server.on({ [list]: rpc([{ ...written, modelPattern: original.modelId }]) });
  await expect(attempt('D')).rejects.toThrow('路由已变更');
  expect(server.writes()).toEqual([update, remove, update, update]);
  serve(kept, removed);
  server.on({
    [list]: rpc([{ ...written, displayName: 'A' }]),
    [update]: rpc({ ...receipt([updated(1)]), updatedAt: '2026-01-03T00:00:00.000Z' }),
  });
  await expect(attempt('D')).resolves.toBe(1);
  expect(server.requests(update).at(-1)?.body).toMatchObject({ displayName: 'D', expectedUpdatedAt: version });
  expect(server.writes()).toEqual([update, remove, update, update, update, remove]);
});

it('移除令牌 8 再把 7 改成 8，重新匹配后只移除原来的 7，保留其他来源和路由池', async () => {
  const target = { ...second, id: 12 };
  const others = [
    { ...kept, id: 13, sourceModel: 'model-b' },
    { ...kept, id: 14, oauthRouteUnitId: 3 },
    { ...kept, id: 15, tokenId: 9 },
  ];
  const read = serve({ ...kept, id: 11 }, target, ...others);
  await expect(switchToken()).resolves.toBe(1);
  expect(read()).toEqual([target, ...others]);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
});

it('编号未变时就地换令牌，删除被移除的另一条通道', async () => {
  const read = serve(kept, second);
  await expect(switchToken()).resolves.toBe(1);
  expect(read()).toEqual([{ ...kept, tokenId: 8, manualOverride: true }]);
  expect(server.requests('POST /api/trpc/routes.updateChannels')[0]?.body).toMatchObject({ updates: [{ id: 1, tokenId: 8 }] });
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel', 'POST /api/trpc/routes.updateChannels']);
});

it('原编号已换好令牌但移除另一条失败，重试只删除原来要移除的编号', async () => {
  let read = serve({ ...kept, tokenId: 8 }, second);
  server.on({
    'POST /api/trpc/routes.removeChannel': () => {
      read = serve(...read());
      return reply(409, { message: '暂时无法移除' });
    },
  });
  await expect(switchToken()).rejects.toThrow(/已保存部分配置.*暂时无法移除.*保留草稿/);
  expect(read().map(({ tokenId }) => tokenId)).toEqual([8, 8]);
  await expect(switchToken()).resolves.toBe(1);
  expect(read().map(({ id, tokenId }) => [id, tokenId])).toEqual([[1, 8]]);
  expect(server.writes()).toEqual([
    'POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel', 'POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel',
  ]);
});

it('原编号未变但服务器新增了同一目标令牌，不能把两条都改成该令牌或擅自删除新通道', async () => {
  serve(kept, { ...second, id: 12 });
  await expect(persistRouteDraft(switched, new AbortController().signal, opened(kept))).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update']);
});

it.each([
  ['旧令牌对应多条通道', [{ ...kept, id: 11 }, { ...kept, id: 13 }]],
  ['原编号和旧令牌分别指向不同通道', [{ ...kept, tokenId: 8 }, { ...kept, id: 11 }]],
  ['旧令牌对应新手动通道', [{ ...kept, id: 11, manualOverride: true }]],
  ['新令牌对应多条通道', [{ ...kept, id: 11 }, { ...second, id: 13 }]],
  ['原编号指向其他来源', [{ ...kept, sourceModel: 'model-b' }]],
  ['原编号指向路由池', [{ ...kept, oauthRouteUnitId: 3 }]],
  ['原编号指向其他令牌', [{ ...kept, tokenId: 9 }]],
] as const)('换令牌后%s时不猜测归属，不改动通道', async (_, current) => {
  serve(...current, { ...second, id: 12 });
  await expect(switchToken()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update']);
});

it('换令牌后回读时目标通道也消失，不能只凭旧通道已移除就提示成功', async () => {
  serve({ ...kept, id: 11 }, { ...second, id: 12 });
  server.on({
    'POST /api/trpc/routes.removeChannel': () => {
      serve();
      return rpc(receipt([updated(11)]));
    },
  });
  await expect(switchToken()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
});

it('换令牌后回读仍是旧令牌，即使编号一致也不能报成功', async () => {
  serve(kept);
  server.on({ 'POST /api/trpc/routes.updateChannels': savedChannels });
  await expect(persistRouteDraft(switched, new AbortController().signal, opened(kept))).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.updateChannels']);
});

/** 新增通道的回执指定令牌 8，之后的回读可能已经发生变化。 */
function addWithToken(tokenId: number | null, changes: Partial<ManagedRouteChannel> = {}) {
  const empty = opened();
  const added = { ...draft.channels[0]!, id: 'draft-new', tokenId };
  const read = serve();
  server.on({
    'POST /api/trpc/routes.createChannels': ({ body: { channels: [body] } }: { body: { channels: [Partial<ManagedRouteChannel>] } }) => {
      const created = channel({ id: 30, accountId: body.accountId, sourceModel: body.sourceModel, tokenId: 8, manualOverride: true });
      read().push({ ...created, ...changes });
      return rpc({ ...receipt([updated(1)]), channels: { 1: { id: created.id, tokenId: created.tokenId } } });
    },
  });
  return persistRouteDraft({ ...empty, channels: [added] }, new AbortController().signal, empty);
}

it('新增时没指定令牌，按创建回执确认服务端选用的默认令牌', async () => {
  await expect(addWithToken(null)).resolves.toBe(1);
  expect(server.requests('POST /api/trpc/routes.createChannels')[0]?.body).toMatchObject({ channels: [{ tokenId: null }] });
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.createChannels']);
});

it.each([
  ['回读令牌与默认令牌不同', null, { tokenId: 9 }],
  ['回读来源改变', null, { sourceModel: 'model-b' }],
  ['服务器替换了显式指定的令牌', 7, {}],
] as const)('新增通道时%s，提示核对并保留草稿', async (_, tokenId, changes) => {
  await expect(addWithToken(tokenId, changes)).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.createChannels']);
});

it('重新匹配后只移除换了编号的目标，保留草稿里的通道和其他来源、令牌、账号或路由池', async () => {
  serve(
    { ...kept, id: 11 },
    { ...removed, id: 12, sourceModel: 'model-b' },
    { ...removed, id: 13, tokenId: 9 },
    { ...removed, id: 14, accountId: 3 },
    { ...removed, id: 15, oauthRouteUnitId: 8 },
    { ...removed, id: 16 },
  );
  await expect(save()).resolves.toBe(1);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
});

it('按原编号正常移除，重试时不重复删除已经消失的通道', async () => {
  serve(kept, removed, { ...removed, id: 3, tokenId: 9 });
  await expect(save()).resolves.toBe(1);
  await expect(save()).resolves.toBe(1);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel', 'POST /api/trpc/routes.update']);
});

it('在草稿里移除后又添加同一来源，保留服务端已经重新匹配的通道', async () => {
  serve(kept, { ...removed, id: 22 });
  const restored = { ...original.channels[1]!, id: 'draft-2', connId: 'candidate:2' };
  const next = { ...draft, channels: [...draft.channels, restored] };
  await expect(persistRouteDraft(next, new AbortController().signal, original)).resolves.toBe(1);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update']);
});

it('只改路由属性时不读取或写入通道', async () => {
  server.on({ 'POST /api/trpc/routes.update': saved });
  const renamed = { ...original, name: 'new-name', channels: original.channels.map((item) => ({ ...item })) };
  await expect(persistRouteDraft(renamed, new AbortController().signal, original)).resolves.toBe(1);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update']);
});

it.each([
  ['原编号指向其他令牌', [{ ...removed, tokenId: 9 }]],
  ['同一来源匹配了多条通道', [{ ...removed, id: 3 }, { ...removed, id: 4 }]],
  ['有人手动添加了同一来源', [{ ...removed, id: 3, manualOverride: true }]],
] as const)('%s 时保留草稿，提示核对，不猜测删除目标', async (_, current) => {
  serve(kept, ...current);
  await expect(save()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update']);
});

it.each([2, 22])('删除后回读仍有同一通道（编号 %i）时保留草稿，再次保存才重试', async (id) => {
  serve(kept, removed);
  server.on({
    'POST /api/trpc/routes.removeChannel': () => {
      serve(kept, { ...removed, id });
      return rpc(receipt([updated(2)]));
    },
  });
  await expect(save()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
  await expect(save()).resolves.toBe(1);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel', 'POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
});

it('回读时保留的编号指向了要移除的来源，停止并提示核对', async () => {
  serve(kept, removed);
  server.on({
    'POST /api/trpc/routes.removeChannel': () => {
      serve({ ...removed, id: 1 });
      return rpc(receipt([updated(2)]));
    },
  });
  await expect(save()).rejects.toThrow(/核对.*保留草稿/);
  expect(server.writes()).toEqual(['POST /api/trpc/routes.update', 'POST /api/trpc/routes.removeChannel']);
});
