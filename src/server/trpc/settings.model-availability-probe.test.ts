import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

const { startModelAvailabilityProbeSchedulerMock, stopModelAvailabilityProbeSchedulerMock } = vi.hoisted(() => ({
  startModelAvailabilityProbeSchedulerMock: vi.fn(),
  stopModelAvailabilityProbeSchedulerMock: vi.fn(),
}));

vi.mock('../services/modelAvailabilityProbeService.js', () => ({
  startModelAvailabilityProbeScheduler: startModelAvailabilityProbeSchedulerMock,
  stopModelAvailabilityProbeScheduler: stopModelAvailabilityProbeSchedulerMock,
}));

type ConfigModule = typeof import('../config.js');
type DbModule = typeof import('../db/index.js');

describe('settings model availability probe runtime setting', () => {
  let app: FastifyInstance;
  let config: ConfigModule['config'];
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const configModule = await import('../config.js');
    const { registerAdminRpc } = await import('./index.js');

    config = configModule.config;

    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.settings).run();
    withConfig({ modelAvailabilityProbeEnabled: false });
    startModelAvailabilityProbeSchedulerMock.mockReset();
    stopModelAvailabilityProbeSchedulerMock.mockReset();
  });

  it('persists enabling the model availability probe and starts the scheduler', async () => {
    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        modelAvailabilityProbeEnabled: true,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = (await app.inject('/api/trpc/settings.read')).json().result.data as { modelAvailabilityProbeEnabled?: boolean };
    expect(updated.modelAvailabilityProbeEnabled).toBe(true);
    expect(config.modelAvailabilityProbeEnabled).toBe(true);
    expect(startModelAvailabilityProbeSchedulerMock).toHaveBeenCalledTimes(1);
    expect(stopModelAvailabilityProbeSchedulerMock).not.toHaveBeenCalled();

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'model_availability_probe_enabled')).get();
    expect(saved?.value).toBe(JSON.stringify(true));

    const getResponse = await app.inject({
      method: 'GET',
      url: '/api/trpc/settings.read',
    });
    expect(getResponse.statusCode).toBe(200);
    expect((getResponse.json().result.data as { modelAvailabilityProbeEnabled?: boolean }).modelAvailabilityProbeEnabled).toBe(true);
  });

  it('persists disabling the model availability probe and stops the scheduler', async () => {
    config.modelAvailabilityProbeEnabled = true;

    const updateResponse = await app.inject({
      method: 'POST',
      url: '/api/trpc/settings.save',
      payload: {
        modelAvailabilityProbeEnabled: false,
      },
    });

    expect(updateResponse.statusCode).toBe(200);
    const updated = (await app.inject('/api/trpc/settings.read')).json().result.data as { modelAvailabilityProbeEnabled?: boolean };
    expect(updated.modelAvailabilityProbeEnabled).toBe(false);
    expect(config.modelAvailabilityProbeEnabled).toBe(false);
    expect(stopModelAvailabilityProbeSchedulerMock).toHaveBeenCalledTimes(1);
    expect(startModelAvailabilityProbeSchedulerMock).not.toHaveBeenCalled();

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'model_availability_probe_enabled')).get();
    expect(saved?.value).toBe(JSON.stringify(false));
  });
});
