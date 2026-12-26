import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate } from 'node:timers/promises';
import { eq } from 'drizzle-orm';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { probeRuntimeModel, type RuntimeModelProbeResult } from './runtimeModelProbe.js';

vi.mock('./runtimeModelProbe.js', () => ({ probeRuntimeModel: vi.fn() }));

const probe = vi.mocked(probeRuntimeModel);
const modelNames = ['model-a', 'model-b', 'model-c'];
const supported: RuntimeModelProbeResult = { status: 'supported', latencyMs: 12, reason: 'OK' };
const unsupported: RuntimeModelProbeResult = { status: 'unsupported', latencyMs: 8, reason: 'unknown model' };

describe('probeSiteModels', () => {
  let dataDir: string;
  let database: typeof import('../db/index.js');
  let probeSiteModels: typeof import('./modelService.js').probeSiteModels;

  beforeAll(async () => {
    dataDir = await mkdtemp(join(tmpdir(), 'metapi-probe-site-models-'));
    vi.stubEnv('DATA_DIR', dataDir);
    vi.stubEnv('DB_TYPE', 'sqlite');
    vi.stubEnv('DB_URL', '');
    await import('../db/migrate.js');
    database = await import('../db/index.js');
    ({ probeSiteModels } = await import('./modelService.js'));
  });

  beforeEach(() => {
    probe.mockReset();
  });

  afterAll(async () => {
    await database.closeDbConnections();
    vi.unstubAllEnvs();
    await rm(dataDir, { recursive: true });
  });

  async function seedSite(name: string) {
    const { db, schema } = database;
    const site = await db.insert(schema.sites).values({
      name, url: `https://${name}.example.test`, platform: 'new-api',
    }).returning().get();
    const account = await db.insert(schema.accounts).values({
      siteId: site.id, accessToken: 'test-token', status: 'active',
    }).returning().get();
    await db.insert(schema.modelAvailability).values(modelNames.map((modelName) => ({
      accountId: account.id, modelName, available: true, checkedAt: null,
    }))).run();
    return { siteId: site.id, accountId: account.id };
  }

  async function expectOnlyModelDisabled(accountId: number, disabledModel: string) {
    const { db, schema } = database;
    const table = schema.modelAvailability;
    const rows = await db.select({ modelName: table.modelName, available: table.available, checkedAt: table.checkedAt })
      .from(table).where(eq(table.accountId, accountId)).orderBy(table.modelName).all();
    expect(rows).toEqual(modelNames.map((modelName) => ({
      modelName,
      available: modelName !== disabledModel,
      checkedAt: modelName === disabledModel ? expect.any(String) : null,
    })));
  }

  it('普通连接发起探测后新加入订阅时，不写入整站禁用名单', async () => {
    const { db, schema } = database;
    const { siteId, accountId } = await seedSite('shared-during-probe');
    probe.mockImplementationOnce(async () => {
      await db.insert(schema.accounts).values({
        siteId, accessToken: 'fixture', oauthProvider: 'claude', username: 'subscription',
      }).run();
      return unsupported;
    });
    const result = await probeSiteModels(siteId, { scope: 'single', accountId, ordinaryOnly: true });
    expect(result).toMatchObject({ success: false, error: expect.stringContaining('订阅账号') });
    expect(await db.select().from(schema.siteDisabledModels).where(eq(schema.siteDisabledModels.siteId, siteId)).all()).toEqual([]);
    await expectOnlyModelDisabled(accountId, '');
  });

  it('中止时仅返回已探测的模型，并写回其不可用状态', async () => {
    const { siteId, accountId } = await seedSite('abort');
    const controller = new AbortController();
    probe.mockImplementationOnce(async () => {
      controller.abort();
      return unsupported;
    });

    const result = await probeSiteModels(siteId, { scope: 'all', concurrency: 1, signal: controller.signal });

    expect(probe).toHaveBeenCalledTimes(1);
    const { modelName } = probe.mock.calls[0][0];
    expect(result).toEqual({
      success: true, scope: 'all', probed: 1, unsupported: 1, details: [{ modelName, ...unsupported }],
    });
    await expectOnlyModelDisabled(accountId, modelName);
  });

  it('正常完成时按原顺序返回全部模型，并写回不可用状态', async () => {
    const { siteId, accountId } = await seedSite('complete');
    probe.mockImplementationOnce(async () => {
      await setImmediate();
      return supported;
    }).mockResolvedValueOnce(unsupported).mockResolvedValueOnce(supported);

    const result = await probeSiteModels(siteId, { scope: 'all', concurrency: 2 });

    const started = probe.mock.calls.map(([{ modelName }]) => modelName);
    expect([...started].sort()).toEqual(modelNames);
    const [first, second, third] = started;
    expect(result).toEqual({
      success: true, scope: 'all', probed: 3, unsupported: 1,
      details: [
        { modelName: first, ...supported },
        { modelName: second, ...unsupported },
        { modelName: third, ...supported },
      ],
    });
    await expectOnlyModelDisabled(accountId, second);
  });
});
