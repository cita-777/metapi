import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { eq } from 'drizzle-orm';

type DbModule = typeof import('../db/index.js');

describe('settings backup webdav api', () => {
  let app: FastifyInstance;
  let db: DbModule['db'];
  let schema: DbModule['schema'];

  beforeAll(async () => {
    ({ db, schema } = await migrateTestDb());
    const { registerAdminRpc } = await import('./index.js');

    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(async () => {
    await db.delete(schema.settings).run();
    await db.delete(schema.events).run();
  });

  it('saves and returns masked webdav config', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/backup.saveWebdav',
      payload: {
        enabled: true,
        fileUrl: 'https://dav.example.com/backups/metapi.json',
        username: 'alice',
        password: 'secret-pass',
        exportType: 'accounts',
        autoSyncEnabled: true,
        autoSyncCron: '0 */6 * * *',
      },
    });

    expect(response.statusCode).toBe(200);
    const body = response.json().result.data as {
      success?: boolean;
      config?: {
        fileUrl?: string;
        username?: string;
        exportType?: string;
        autoSyncEnabled?: boolean;
        autoSyncCron?: string;
        hasPassword?: boolean;
        passwordMasked?: string;
      };
    };
    expect(body.success).toBe(true);
    expect(body.config).toMatchObject({
      fileUrl: 'https://dav.example.com/backups/metapi.json',
      username: 'alice',
      exportType: 'accounts',
      autoSyncEnabled: true,
      autoSyncCron: '0 */6 * * *',
      hasPassword: true,
    });
    expect(body.config?.passwordMasked).toBeTruthy();

    const saved = await db.select().from(schema.settings).where(eq(schema.settings.key, 'backup_webdav_config_v1')).get();
    expect(saved?.value).toContain('"fileUrl":"https://dav.example.com/backups/metapi.json"');
    expect(saved?.value).toContain('"password":"secret-pass"');
  });

  it('配置已保存而定时上传未启动时保留回执，重新加载后只保留一个计划', async () => {
    const cron = (await import('node-cron')).default;
    const { reloadBackupWebdavScheduler, __resetBackupWebdavSchedulerForTests } = await import('../services/backupService.js');
    __resetBackupWebdavSchedulerForTests();
    const initial = cron.getTasks().size;
    const schedule = vi.spyOn(cron, 'schedule').mockImplementationOnce(() => { throw new Error('private-detail'); });
    const state = async () => (await app.inject({ url: '/api/trpc/backup.webdav' })).json().result.data;
    try {
      const response = await app.inject({
        method: 'POST', url: '/api/trpc/backup.saveWebdav',
        payload: {
          enabled: true, fileUrl: 'https://dav.example.test/backup', autoSyncEnabled: true,
          autoSyncCron: '0 3 * * *', password: 'private-password',
        },
      });
      const saved = await state();
      expect(saved.config.autoSyncEnabled).toBe(true);
      expect(response.statusCode).toBe(200);
      expect(response.body).not.toMatch(/private-detail|private-password/);
      expect(response.json().result.data).toEqual(saved);
      expect(saved.state.schedulePending).toBe(true);
      expect(schedule).toHaveBeenCalledTimes(1);
      await reloadBackupWebdavScheduler();
      expect((await state()).state.schedulePending).toBe(false);
      await Promise.all([reloadBackupWebdavScheduler(), reloadBackupWebdavScheduler()]);
      expect(cron.getTasks().size).toBe(initial + 1);
    } finally {
      schedule.mockRestore();
      __resetBackupWebdavSchedulerForTests();
    }
    expect(cron.getTasks().size).toBe(initial);
  });

  it('另一页更换网盘文件、账号或上传范围后，旧页面不能上传或恢复', async () => {
    const saved = { fileUrl: 'https://dav.example.test/current.json', username: 'team', exportType: 'all' };
    const setup = await app.inject({
      method: 'POST', url: '/api/trpc/backup.saveWebdav', payload: { ...saved, enabled: true },
    });
    expect(setup.statusCode).toBe(200);
    const remote = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('不应访问网盘'));
    try {
      for (const method of ['exportWebdav', 'importWebdav']) {
        const send = (payload: object) => app.inject({ method: 'POST', url: '/api/trpc/backup.' + method, payload });
        expect((await send({})).statusCode).toBe(400);
        for (const changed of [{ fileUrl: 'https://dav.example.test/old.json' }, { username: 'other' }, { exportType: 'preferences' }]) {
          const response = await send({ ...saved, ...changed });
          expect(response.statusCode).toBe(409);
          expect(response.body).not.toContain('dav.example.test');
        }
      }
      expect(remote).not.toHaveBeenCalled();
    } finally {
      remote.mockRestore();
    }
  });

  it('exports current backup to webdav through settings route', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockResolvedValue(new Response(null, { status: 201 }));
    try {
      await db.insert(schema.settings).values({
        key: 'backup_webdav_config_v1',
        value: JSON.stringify({
          enabled: true,
          fileUrl: 'https://dav.example.com/backups/metapi.json',
          username: 'alice',
          password: 'secret-pass',
          exportType: 'all',
          autoSyncEnabled: false,
          autoSyncCron: '0 * * * *',
        }),
      }).run();

      const response = await app.inject({
        method: 'POST',
        url: '/api/trpc/backup.exportWebdav',
        payload: { fileUrl: 'https://dav.example.com/backups/metapi.json', username: 'alice', exportType: 'all' },
      });

      expect(response.statusCode).toBe(200);
      expect(response.json().result.data).toMatchObject({ stateSaved: true, exportType: 'all' });
      expect(response.body).not.toContain('dav.example.com');
      expect(fetchSpy).toHaveBeenCalledTimes(1);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('rejects invalid exportType payload when saving webdav config', async () => {
    const response = await app.inject({
      method: 'POST',
      url: '/api/trpc/backup.saveWebdav',
      payload: {
        enabled: true,
        fileUrl: 'https://dav.example.com/backups/metapi.json',
        exportType: 123,
      },
    });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });

  it('rejects invalid export body type instead of silently falling back', async () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch');
    fetchSpy.mockResolvedValue(new Response(null, { status: 201 }));
    try {
      await db.insert(schema.settings).values({
        key: 'backup_webdav_config_v1',
        value: JSON.stringify({
          enabled: true,
          fileUrl: 'https://dav.example.com/backups/metapi.json',
          username: 'alice',
          password: 'secret-pass',
          exportType: 'all',
          autoSyncEnabled: false,
          autoSyncCron: '0 * * * *',
        }),
      }).run();

      const response = await app.inject({
        method: 'POST',
        url: '/api/trpc/backup.exportWebdav',
        payload: { fileUrl: 'https://dav.example.com/backups/metapi.json', username: 'alice', exportType: 123 },
      });

      expect(response.statusCode).toBe(400);
      expect(response.json().error.data.code).toBe('BAD_REQUEST');
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
