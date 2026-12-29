import { createRouteApp, migrateTestDb } from '../test-fixtures/tempDb.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { fetchMock } from '../test-fixtures/undiciMock.js';
import type { FastifyInstance } from 'fastify';
import { beforeAll, beforeEach, describe, expect, it } from 'vitest';

describe('settings notification test route', () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    await migrateTestDb();
    const { registerAdminRpc } = await import('./index.js');
    app = await createRouteApp(registerAdminRpc);
  });

  beforeEach(() => {
    fetchMock.mockReset();
    fetchMock.mockImplementation(async () => new Response(JSON.stringify({ code: 200 }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    }));
    withConfig({
      webhookEnabled: true,
      webhookUrl: 'https://hooks.example.com/notify',
      barkEnabled: true,
      barkUrl: 'https://bark.example.com/device-key',
      serverChanEnabled: true,
      serverChanKey: '',
      telegramEnabled: false,
      smtpEnabled: false,
    });
  });

  const test = (payload: object = {}) => app.inject({ method: 'POST', url: '/api/trpc/settings.testNotification', payload });
  const hosts = () => fetchMock.mock.calls.map(([url]) => new URL(String(url)).hostname).sort();

  it('只测试指定的渠道，不打扰其他已启用的渠道', async () => {
    const response = await test({ channel: 'bark' });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: true,
      attempted: 1,
      channels: [{ channel: 'bark', attempted: true, succeeded: true, error: null }],
    });
    expect(hosts()).toEqual(['bark.example.com']);
  });

  it('不指定渠道时测试全部已配置的渠道', async () => {
    const response = await test();

    expect(response.json().result.data).toMatchObject({ success: true, attempted: 2 });
    expect(hosts()).toEqual(['bark.example.com', 'hooks.example.com']);
  });

  it('指定的渠道没有填写地址时说明原因，不用其他渠道的结果代替', async () => {
    const response = await test({ channel: 'serverchan' });

    expect(response.statusCode).toBe(200);
    expect(response.json().result.data).toMatchObject({
      success: false,
      channels: [{ channel: 'serverchan', attempted: false, succeeded: false, error: '通知渠道未配置或已停用' }],
    });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('拒绝不认识的渠道名', async () => {
    const response = await test({ channel: 'pager' });

    expect(response.statusCode).toBe(400);
    expect(response.json().error.data.code).toBe('BAD_REQUEST');
  });
});
