import { clientForm } from '../../test-fixtures/clientPost.js';
import { createRouteApp, migrateTestDb } from '../../test-fixtures/tempDb.js';
import { fetchMock } from '../../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

type DbModule = typeof import('../../db/index.js');
type StoreModule = typeof import('../../services/proxyVideoTaskStore.js');

const OWNER_KEY = 'sk-video-owner-test';
const OTHER_KEY = 'sk-video-other-test';
const GLOBAL_PROXY_TOKEN = 'sk-video-global-proxy-test';
const UPSTREAM_BASE_URL = 'https://upstream.example.com';

// 只替换选路和记账，保留真实鉴权、视频路由和 SQLite 映射。
vi.mock('../../proxy-core/channelSelection.js', async (load) => ({
  ...await load<typeof import('../../proxy-core/channelSelection.js')>(),
  selectProxyChannelForAttempt: async () => ({
    selected: {
      site: { id: 44, url: UPSTREAM_BASE_URL, platform: 'openai' },
      account: { id: 33 },
      channel: { id: 11 },
      tokenValue: 'test-upstream-channel',
      actualModel: 'sora-2',
    },
    stickyPreferredChannelId: null,
  }),
}));

vi.mock('../../proxy-core/surfaces/sharedSurface.js', () => ({
  recordProxyAttemptSuccess: vi.fn(),
  recordProxyAttemptFailure: vi.fn(),
}));

describe('video task ownership through proxy auth', () => {
  let app: FastifyInstance;
  let database: DbModule;
  let store: StoreModule;
  let ownerKeyId: number;

  const ownerOf = () => ({ ownerType: 'managed_key' as const, ownerId: String(ownerKeyId) });
  const callVideo = (method: 'GET' | 'DELETE', id: string, token: string) => app.inject({
    method,
    url: `/v1/videos/${id}`,
    headers: { authorization: `Bearer ${token}` },
  });

  beforeAll(async () => {
    database = await migrateTestDb();
    const { config } = await import('../../config.js');
    config.proxyToken = GLOBAL_PROXY_TOKEN;
    config.notifyEnabled = false;

    const insertKey = async (name: string, key: string) => (
      await database.db.insert(database.schema.downstreamApiKeys).values({ name, key }).returning().get()
    ).id;
    ownerKeyId = await insertKey('video-owner', OWNER_KEY);
    await insertKey('video-other', OTHER_KEY);

    store = await import('../../services/proxyVideoTaskStore.js');
    const auth = await import('../../middleware/auth.js');
    const { videosProxyRoute } = await import('./videos.js');
    app = await createRouteApp(async (proxy) => {
      proxy.addHook('onRequest', auth.proxyAuthMiddleware);
      await proxy.register(videosProxyRoute);
    });
  });

  beforeEach(async () => {
    await database.db.delete(database.schema.proxyVideoTasks).run();
    fetchMock.mockReset();
    fetchMock.mockImplementation(async (_url: string, init?: { method?: string }) => {
      if (init?.method === 'DELETE') return new Response(null, { status: 200 });
      return new Response(JSON.stringify({
        id: 'video-upstream',
        object: 'video',
        status: 'completed',
        prompt: 'owner-only prompt',
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    });
  });

  it('keeps a managed key video task private to the key that created it', async () => {
    const created = await app.inject(await clientForm('videos', 'sora-2', {
      headers: { authorization: `Bearer ${OWNER_KEY}` }, prompt: 'owner-only prompt',
    }));
    expect(created.statusCode, created.body).toBe(200);
    const { id: publicId } = created.json<{ id: string }>();
    expect(publicId).toMatch(/^vid_[0-9a-f]{32}$/);
    expect(await store.getProxyVideoTaskByPublicIdForOwner(publicId, ownerOf())).toMatchObject({
      ...ownerOf(),
      upstreamVideoId: 'video-upstream',
    });
    fetchMock.mockClear();

    for (const [method, token] of [
      ['GET', OTHER_KEY],
      ['DELETE', OTHER_KEY],
      ['GET', GLOBAL_PROXY_TOKEN],
      ['DELETE', GLOBAL_PROXY_TOKEN],
    ] as const) {
      const denied = await callVideo(method, publicId, token);
      expect(denied.statusCode, `${method} ${denied.body}`).toBe(404);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    const read = await callVideo('GET', publicId, OWNER_KEY);
    expect(read.statusCode, read.body).toBe(200);
    expect(read.json()).toMatchObject({ id: publicId, prompt: 'owner-only prompt' });
    expect(fetchMock).toHaveBeenCalledWith(
      `${UPSTREAM_BASE_URL}/v1/videos/video-upstream`,
      expect.objectContaining({ method: 'GET' }),
    );

    const removed = await callVideo('DELETE', publicId, OWNER_KEY);
    expect(removed.statusCode, removed.body).toBe(200);
    expect(await store.getProxyVideoTaskByPublicIdForOwner(publicId, ownerOf())).toBeNull();
  });

  it('无凭据的任务仅向所有者返回 410，查询和删除均不访问上游或改写记录', async () => {
    const { publicId } = await store.saveProxyVideoTask({
      ...ownerOf(), upstreamVideoId: 'video-upstream', siteUrl: UPSTREAM_BASE_URL, tokenValue: '',
      requestedModel: 'sora-2', actualModel: 'sora-2', accountId: null, channelId: null,
      statusSnapshot: { status: 'queued' }, lastUpstreamStatus: 202,
    });
    const read = () => store.getProxyVideoTaskByPublicIdForOwner(publicId, ownerOf());
    const before = await read();
    for (const method of ['GET', 'DELETE'] as const) {
      const missing = await callVideo(method, 'vid_missing', OTHER_KEY);
      const denied = await callVideo(method, publicId, OTHER_KEY);
      expect(denied.statusCode).toBe(404);
      expect(denied.json()).toEqual(missing.json());
      const response = await callVideo(method, publicId, OWNER_KEY);
      expect(fetchMock).not.toHaveBeenCalled();
      expect(response.statusCode).toBe(410);
      expect(response.json().error.message).toMatch(/video task.*credential.*unavailable/i);
      expect(await read()).toEqual(before);
    }
  });

  it('已解除关联的保留任务仍用创建时的地址和凭据查询及删除', async () => {
    const { publicId } = await store.saveProxyVideoTask({
      ...ownerOf(), upstreamVideoId: 'video-upstream', siteUrl: UPSTREAM_BASE_URL, tokenValue: 'previous',
      requestedModel: 'sora-2', actualModel: 'sora-2', accountId: null, channelId: null,
    });
    for (const method of ['GET', 'DELETE'] as const) {
      expect((await callVideo(method, publicId, OWNER_KEY)).statusCode).toBe(200);
      expect(fetchMock).toHaveBeenLastCalledWith(
        `${UPSTREAM_BASE_URL}/v1/videos/video-upstream`,
        expect.objectContaining({ method, headers: expect.objectContaining({ Authorization: 'Bearer previous' }) }),
      );
    }
    expect(await store.getProxyVideoTaskByPublicIdForOwner(publicId, ownerOf())).toBeNull();
  });

  it('assigns video tasks without a recorded owner to the global proxy token', async () => {
    await database.db.insert(database.schema.proxyVideoTasks).values({
      publicId: 'vid_legacy_task',
      upstreamVideoId: 'video-upstream',
      siteUrl: UPSTREAM_BASE_URL,
      tokenValue: 'sk-upstream-channel',
    }).run();

    expect((await callVideo('GET', 'vid_legacy_task', OWNER_KEY)).statusCode).toBe(404);
    expect((await callVideo('DELETE', 'vid_legacy_task', OWNER_KEY)).statusCode).toBe(404);
    expect(fetchMock).not.toHaveBeenCalled();

    const read = await callVideo('GET', 'vid_legacy_task', GLOBAL_PROXY_TOKEN);
    expect(read.statusCode, read.body).toBe(200);
    expect(read.json()).toMatchObject({ id: 'vid_legacy_task' });
    expect((await callVideo('DELETE', 'vid_legacy_task', GLOBAL_PROXY_TOKEN)).statusCode).toBe(200);
  });

  it('requires the original owner for snapshot writes and deletes in the store', async () => {
    const { publicId } = await store.saveProxyVideoTask({
      ...ownerOf(),
      upstreamVideoId: 'video-upstream',
      siteUrl: UPSTREAM_BASE_URL,
      tokenValue: 'test-upstream-channel',
      requestedModel: 'sora-2',
      actualModel: 'sora-2',
      channelId: null,
      accountId: null,
      statusSnapshot: { status: 'queued' },
    });
    for (const other of [
      { ...ownerOf(), ownerId: 'different' },
      { ...ownerOf(), ownerType: 'global_proxy_token' as const },
    ]) {
      await store.refreshProxyVideoTaskSnapshot(publicId, other, { statusSnapshot: { status: 'done' } });
      await store.deleteProxyVideoTaskByPublicIdForOwner(publicId, other);
      expect(await store.getProxyVideoTaskByPublicIdForOwner(publicId, ownerOf())).toMatchObject({
        statusSnapshot: { status: 'queued' },
      });
    }
    await store.refreshProxyVideoTaskSnapshot(publicId, ownerOf(), { statusSnapshot: { status: 'done' } });
    expect(await store.getProxyVideoTaskByPublicIdForOwner(publicId, ownerOf())).toMatchObject({
      statusSnapshot: { status: 'done' },
    });
  });
});
