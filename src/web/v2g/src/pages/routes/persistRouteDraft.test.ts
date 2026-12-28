// @vitest-environment jsdom
import { expect, it } from 'vitest';
import { server, setupPageTests, type ServedRequest } from '@/testing/page';
import { channel, route } from '@/testing/records';
import type { ManagedRouteChannel } from '../../../../api';
import { persistRouteDraft, projectRoutesResources } from './useRoutesResources';

setupPageTests();

const removed = channel({ id: 2, sourceModel: 'model-a' });
const kept = { ...removed, id: 1, tokenId: 7 };
const original = projectRoutesResources({
  routes: [route({ modelPattern: 'model-?', channels: [kept, removed] })],
  decisions: {},
  models: [],
}, String).routes[0]!;
const draft = { ...original, modelId: 'model-*', channels: original.channels.slice(0, 1) };
const save = () => persistRouteDraft(draft, new AbortController().signal, original);

function serve(...channels: ManagedRouteChannel[]) {
  server.on({
    'PUT /api/routes/1': {},
    'GET /api/routes/1/channels': () => channels,
    'DELETE /api/channels/:id': ({ params }: ServedRequest) => {
      channels = channels.filter(({ id }) => String(id) !== params.id);
      return { success: true };
    },
  });
}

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
