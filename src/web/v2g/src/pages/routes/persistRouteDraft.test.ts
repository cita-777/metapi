// @vitest-environment jsdom
import { expect, it } from 'vitest';
import { server, setupPageTests, type ServedRequest } from '@/testing/page';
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
    'PUT /api/routes/1': {},
    'GET /api/routes/1/channels': () => channels,
    'PUT /api/channels/:id': ({ params, body }: { params: { id: string }; body: Partial<ManagedRouteChannel> }) => {
      channels = channels.map((item) => String(item.id) === params.id ? { ...item, ...body, manualOverride: true } : item);
      return channels.find((item) => String(item.id) === params.id);
    },
    'DELETE /api/channels/:id': ({ params }: ServedRequest) => {
      channels = channels.filter(({ id }) => String(id) !== params.id);
      return { success: true };
    },
  });
  return () => channels;
}

const second = { ...removed, tokenId: 8 };
const switched = { ...draft, channels: [{ ...draft.channels[0]!, tokenId: 8 }] };
const switchToken = () => persistRouteDraft(switched, new AbortController().signal, opened(kept, second));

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
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/11']);
});

it('编号未变时就地换令牌，删除被移除的另一条通道', async () => {
  const read = serve(kept, second);
  await expect(switchToken()).resolves.toBe(1);
  expect(read()).toEqual([{ ...kept, tokenId: 8, manualOverride: true }]);
  expect(server.requests('PUT /api/channels/:id')[0]?.body).toEqual({ tokenId: 8 });
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'PUT /api/channels/1', 'DELETE /api/channels/2']);
});

it('原编号已换好令牌但移除另一条失败，重试只删除原来要移除的编号', async () => {
  let read = serve(kept, second);
  server.on({
    'DELETE /api/channels/:id': () => {
      read = serve(...read());
      return { success: false, message: '暂时无法移除' };
    },
  });
  await expect(switchToken()).rejects.toThrow(/已保存部分配置.*暂时无法移除.*保留草稿/);
  expect(read().map(({ tokenId }) => tokenId)).toEqual([8, 8]);
  await expect(switchToken()).resolves.toBe(1);
  expect(read().map(({ id, tokenId }) => [id, tokenId])).toEqual([[1, 8]]);
  expect(server.writes()).toEqual([
    'PUT /api/routes/1', 'PUT /api/channels/1', 'DELETE /api/channels/2', 'PUT /api/routes/1', 'DELETE /api/channels/2',
  ]);
});

it('原编号未变但服务器新增了同一目标令牌，不能把两条都改成该令牌或擅自删除新通道', async () => {
  serve(kept, { ...second, id: 12 });
  await expect(persistRouteDraft(switched, new AbortController().signal, opened(kept))).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1']);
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
  expect(server.writes()).toEqual(['PUT /api/routes/1']);
});

it('换令牌后回读时目标通道也消失，不能只凭旧通道已移除就提示成功', async () => {
  serve({ ...kept, id: 11 }, { ...second, id: 12 });
  server.on({
    'DELETE /api/channels/:id': () => {
      serve();
      return { success: true };
    },
  });
  await expect(switchToken()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/11']);
});

it('换令牌后回读仍是旧令牌，即使编号一致也不能报成功', async () => {
  serve(kept);
  server.on({ 'PUT /api/channels/:id': { success: true } });
  await expect(persistRouteDraft(switched, new AbortController().signal, opened(kept))).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'PUT /api/channels/1']);
});

/** 新增通道的回执指定令牌 8，之后的回读可能已经发生变化。 */
function addWithToken(tokenId: number | null, changes: Partial<ManagedRouteChannel> = {}) {
  const empty = opened();
  const added = { ...draft.channels[0]!, id: 'draft-new', tokenId };
  const read = serve();
  server.on({
    'POST /api/routes/1/channels': ({ body }: { body: Partial<ManagedRouteChannel> }) => {
      const created = channel({ ...body, id: 30, tokenId: 8, manualOverride: true });
      read().push({ ...created, ...changes });
      return created;
    },
  });
  return persistRouteDraft({ ...empty, channels: [added] }, new AbortController().signal, empty);
}

it('新增时没指定令牌，按创建回执确认服务端选用的默认令牌', async () => {
  await expect(addWithToken(null)).resolves.toBe(1);
  expect(server.requests('POST /api/routes/1/channels')[0]?.body).toMatchObject({ tokenId: null });
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'POST /api/routes/1/channels']);
});

it.each([
  ['回读令牌与默认令牌不同', null, { tokenId: 9 }],
  ['回读来源改变', null, { sourceModel: 'model-b' }],
  ['服务器替换了显式指定的令牌', 7, {}],
] as const)('新增通道时%s，提示核对并保留草稿', async (_, tokenId, changes) => {
  await expect(addWithToken(tokenId, changes)).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'POST /api/routes/1/channels']);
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
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/16']);
});

it('按原编号正常移除，重试时不重复删除已经消失的通道', async () => {
  serve(kept, removed, { ...removed, id: 3, tokenId: 9 });
  await expect(save()).resolves.toBe(1);
  await expect(save()).resolves.toBe(1);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/2', 'PUT /api/routes/1']);
});

it('在草稿里移除后又添加同一来源，保留服务端已经重新匹配的通道', async () => {
  serve(kept, { ...removed, id: 22 });
  const restored = { ...original.channels[1]!, id: 'draft-2', connId: 'candidate:2' };
  const next = { ...draft, channels: [...draft.channels, restored] };
  await expect(persistRouteDraft(next, new AbortController().signal, original)).resolves.toBe(1);
  expect(server.writes()).toEqual(['PUT /api/routes/1']);
});

it('只改路由属性时不读取或写入通道', async () => {
  server.on({ 'PUT /api/routes/1': {} });
  const renamed = { ...original, name: 'new-name', channels: original.channels.map((item) => ({ ...item })) };
  await expect(persistRouteDraft(renamed, new AbortController().signal, original)).resolves.toBe(1);
  expect(server.writes()).toEqual(['PUT /api/routes/1']);
});

it.each([
  ['原编号指向其他令牌', [{ ...removed, tokenId: 9 }]],
  ['同一来源匹配了多条通道', [{ ...removed, id: 3 }, { ...removed, id: 4 }]],
  ['有人手动添加了同一来源', [{ ...removed, id: 3, manualOverride: true }]],
] as const)('%s 时保留草稿，提示核对，不猜测删除目标', async (_, current) => {
  serve(kept, ...current);
  await expect(save()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1']);
});

it.each([2, 22])('删除后回读仍有同一通道（编号 %i）时保留草稿，再次保存才重试', async (id) => {
  serve(kept, removed);
  server.on({
    'DELETE /api/channels/:id': () => {
      serve(kept, { ...removed, id });
      return { success: true };
    },
  });
  await expect(save()).rejects.toThrow(/已保存部分配置.*核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/2']);
  await expect(save()).resolves.toBe(1);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/2', 'PUT /api/routes/1', `DELETE /api/channels/${id}`]);
});

it('回读时保留的编号指向了要移除的来源，停止并提示核对', async () => {
  serve(kept, removed);
  server.on({
    'DELETE /api/channels/:id': () => {
      serve({ ...removed, id: 1 });
      return { success: true };
    },
  });
  await expect(save()).rejects.toThrow(/核对.*保留草稿/);
  expect(server.writes()).toEqual(['PUT /api/routes/1', 'DELETE /api/channels/2']);
});
