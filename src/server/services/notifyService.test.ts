import { fetchMock } from '../test-fixtures/undiciMock.js';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const sendMailMock = vi.fn();
const createTransportMock = vi.fn(() => ({
  sendMail: (...args: unknown[]) => sendMailMock(...args),
}));

vi.mock('nodemailer', () => ({
  default: {
    createTransport: (...args: unknown[]) => (createTransportMock as any)(...args),
  },
  createTransport: (...args: unknown[]) => (createTransportMock as any)(...args),
}));

const withExplicitProxyRequestInitMock = vi.fn(
  (_proxyUrl: unknown, options?: Record<string, unknown>) => {
    if (_proxyUrl) return { ...(options || {}), dispatcher: 'mock-proxy-dispatcher' };
    return options ?? {};
  },
);

vi.mock('./siteProxy.js', () => ({
  withExplicitProxyRequestInit: withExplicitProxyRequestInitMock,
}));

describe('notifyService', () => {
  beforeEach(async () => {
    vi.resetModules();
    sendMailMock.mockReset();
    createTransportMock.mockClear();
    fetchMock.mockReset();
    withExplicitProxyRequestInitMock.mockClear();

    const { config } = await import('../config.js');
    config.notifyCooldownSec = 300;
    config.webhookEnabled = false;
    config.webhookUrl = '';
    config.barkEnabled = false;
    config.barkUrl = '';
    config.serverChanEnabled = false;
    config.serverChanKey = '';
    (config as any).telegramEnabled = false;
    (config as any).telegramBotToken = '';
    (config as any).telegramChatId = '';
    (config as any).telegramUseSystemProxy = false;
    config.systemProxyUrl = '';
    (config as any).telegramMessageThreadId = '';
    config.smtpEnabled = true;
    config.smtpHost = 'smtp.example.com';
    config.smtpPort = 465;
    config.smtpSecure = true;
    config.smtpUser = 'demo-user';
    config.smtpPass = 'demo-pass';
    config.smtpFrom = 'sender@example.com';
    config.smtpTo = 'receiver@example.com';
  });

  it('bypasses cooldown when bypassThrottle is enabled', async () => {
    sendMailMock.mockResolvedValue({ accepted: ['receiver@example.com'] });
    const { sendNotification } = await import('./notifyService.js');

    await (sendNotification as any)('测试通知', 'same-message', 'info', { bypassThrottle: true });
    await (sendNotification as any)('测试通知', 'same-message', 'info', { bypassThrottle: true });

    expect(sendMailMock).toHaveBeenCalledTimes(2);
  });

  it('throws when strict delivery is required and no channels are enabled', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;

    const { sendNotification } = await import('./notifyService.js');
    await expect(
      (sendNotification as any)('测试通知', 'message', 'info', {
        requireChannel: true,
        throwOnFailure: true,
      }),
    ).rejects.toThrow('未启用任何通知渠道');
  });

  it('throws when strict delivery is required and all channel sends fail', async () => {
    sendMailMock.mockRejectedValue(new Error('smtp auth failed'));
    const { sendNotification } = await import('./notifyService.js');

    await expect(
      (sendNotification as any)('测试通知', 'message', 'info', {
        bypassThrottle: true,
        throwOnFailure: true,
      }),
    ).rejects.toThrow(/smtp auth failed|通知发送失败/);
  });

  it('includes failed channel details when all enabled channels fail', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true;
    config.webhookUrl = 'https://webhook.example.com/notify';
    config.barkEnabled = true;
    config.barkUrl = 'https://api.day.app/mock-key';
    config.smtpEnabled = false;

    fetchMock
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
      })
      .mockResolvedValueOnce({
        ok: false,
        status: 503,
      });

    const { sendNotification } = await import('./notifyService.js');

    await expect(
      (sendNotification as any)('测试通知', 'message', 'info', {
        bypassThrottle: true,
        throwOnFailure: true,
      }),
    ).rejects.toThrow(/webhook|bark|Webhook 响应状态|Bark 响应状态/i);
  });

  it('sends enterprise wechat webhook payload as structured text message', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true;
    config.webhookUrl = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo-key';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ errcode: 0, errmsg: 'ok' }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'message', 'info', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const call = fetchMock.mock.calls[0] as [string, { body?: string }];
    expect(call[0]).toContain('qyapi.weixin.qq.com/cgi-bin/webhook/send');

    const payload = JSON.parse(call[1]?.body || '{}') as { msgtype?: string; text?: { content?: string } };
    expect(Array.isArray(payload)).toBe(false);
    expect(payload.msgtype).toBe('text');
    expect(payload.text?.content || '').toContain('[metapi][INFO] 测试通知');
    expect(payload.text?.content || '').toContain('message');
  });

  it('fails when enterprise wechat webhook returns non-zero errcode', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true;
    config.webhookUrl = 'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=demo-key';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ errcode: 93000, errmsg: 'invalid json' }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await expect(
      sendNotification('测试通知', 'message', 'info', {
        bypassThrottle: true,
        throwOnFailure: true,
      }),
    ).rejects.toThrow(/企业微信|93000|invalid json/);
  });

  it('includes local time and utc time labels in smtp payload', async () => {
    sendMailMock.mockResolvedValue({ accepted: ['receiver@example.com'] });
    const { sendNotification } = await import('./notifyService.js');

    await sendNotification('测试通知', 'message', 'info', { bypassThrottle: true });

    expect(sendMailMock).toHaveBeenCalledTimes(1);
    const payload = sendMailMock.mock.calls[0]?.[0] as { text?: string };
    expect(payload?.text || '').toContain('Local Time:');
    expect(payload?.text || '').toContain('UTC Time:');
  });

  it('sends telegram message without topic when telegram thread id is empty', async () => {
    const { config } = await import('../config.js');
    (config as any).telegramEnabled = true;
    (config as any).telegramBotToken = '123456:telegram-token';
    (config as any).telegramChatId = '-1001234567890';
    (config as any).telegramMessageThreadId = '';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue(Response.json({ ok: true }));

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'message', 'warning', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'https://api.telegram.org/bot123456:telegram-token/sendMessage',
      expect.objectContaining({
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    const rawBody = fetchMock.mock.calls[0]?.[1] as { body?: string };
    const payload = JSON.parse(rawBody?.body || '{}') as { chat_id?: string; text?: string; message_thread_id?: number };
    expect(payload.chat_id).toBe('-1001234567890');
    expect(payload.message_thread_id).toBeUndefined();
    expect(payload.text || '').toContain('Level: warning');
    expect(payload.text || '').toContain('Local Time:');
    expect(payload.text || '').toContain('UTC Time:');
  });

  it('sends telegram topic id when telegram thread id is configured', async () => {
    const { config } = await import('../config.js');
    (config as any).telegramEnabled = true;
    (config as any).telegramBotToken = '123456:telegram-token';
    (config as any).telegramChatId = '-1001234567890';
    (config as any).telegramMessageThreadId = '77';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue(Response.json({ ok: true }));

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'message', 'warning', { bypassThrottle: true, throwOnFailure: true });

    const rawBody = fetchMock.mock.calls[0]?.[1] as { body?: string };
    const payload = JSON.parse(rawBody?.body || '{}') as { message_thread_id?: number };
    expect(payload.message_thread_id).toBe(77);
  });

  it('uses TELEGRAM_API_BASE_URL when configured', async () => {
    const { config } = await import('../config.js');
    (config as any).telegramEnabled = true;
    (config as any).telegramBotToken = '123456:telegram-token';
    (config as any).telegramChatId = '-1001234567890';
    (config as any).telegramApiBaseUrl = 'https://tg-proxy.example.com/custom/';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue(Response.json({ ok: true }));

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'message', 'warning', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledWith(
      'https://tg-proxy.example.com/custom/bot123456:telegram-token/sendMessage',
      expect.objectContaining({
        method: 'POST',
      }),
    );
  });

  it('applies system proxy dispatcher when telegramUseSystemProxy is enabled', async () => {
    const { config } = await import('../config.js');
    (config as any).telegramEnabled = true;
    (config as any).telegramBotToken = '123456:telegram-token';
    (config as any).telegramChatId = '-1001234567890';
    (config as any).telegramUseSystemProxy = true;
    config.systemProxyUrl = 'http://127.0.0.1:7890';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue(Response.json({ ok: true }));

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'proxy-test', 'info', { bypassThrottle: true, throwOnFailure: true });

    expect(withExplicitProxyRequestInitMock).toHaveBeenCalledWith(
      'http://127.0.0.1:7890',
      expect.objectContaining({ method: 'POST' }),
    );
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining('/sendMessage'),
      expect.objectContaining({ dispatcher: 'mock-proxy-dispatcher' }),
    );
  });

  it('does not apply proxy dispatcher when telegramUseSystemProxy is disabled', async () => {
    const { config } = await import('../config.js');
    (config as any).telegramEnabled = true;
    (config as any).telegramBotToken = '123456:telegram-token';
    (config as any).telegramChatId = '-1001234567890';
    (config as any).telegramUseSystemProxy = false;
    config.systemProxyUrl = 'http://127.0.0.1:7890';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue(Response.json({ ok: true }));

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'no-proxy-test', 'info', { bypassThrottle: true, throwOnFailure: true });

    expect(withExplicitProxyRequestInitMock).toHaveBeenCalledWith(
      null,
      expect.objectContaining({ method: 'POST' }),
    );
    const fetchOptions = fetchMock.mock.calls[0]?.[1] as Record<string, unknown>;
    expect(fetchOptions.dispatcher).toBeUndefined();
  });

  it('sends feishu webhook payload with msg_type text format', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true;
    config.webhookUrl = 'https://open.feishu.cn/open-apis/bot/v2/hook/demo-token';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 0, msg: 'success' }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'feishu message', 'info', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const call = fetchMock.mock.calls[0] as [string, { body?: string }];
    expect(call[0]).toContain('open.feishu.cn/open-apis/bot/v2/hook/');

    const payload = JSON.parse(call[1]?.body || '{}') as { msg_type?: string; content?: { text?: string } };
    expect(payload.msg_type).toBe('text');
    expect(payload.content?.text || '').toContain('[metapi][INFO] 测试通知');
    expect(payload.content?.text || '').toContain('feishu message');
  });

  it('fails when feishu webhook returns non-zero code', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true;
    config.webhookUrl = 'https://open.feishu.cn/open-apis/bot/v2/hook/demo-token';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 19001, msg: 'param invalid' }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await expect(
      sendNotification('测试通知', 'message', 'info', {
        bypassThrottle: true,
        throwOnFailure: true,
      }),
    ).rejects.toThrow(/飞书|19001|param invalid/);
  });

  it('sends feishu webhook payload for larksuite.com domain', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true;
    config.webhookUrl = 'https://open.larksuite.com/open-apis/bot/v2/hook/demo-token';
    config.smtpEnabled = false;

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 0, msg: 'success' }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'lark message', 'warning', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const call = fetchMock.mock.calls[0] as [string, { body?: string }];
    expect(call[0]).toContain('open.larksuite.com/open-apis/bot/v2/hook/');

    const payload = JSON.parse(call[1]?.body || '{}') as { msg_type?: string; content?: { text?: string } };
    expect(payload.msg_type).toBe('text');
    expect(payload.content?.text || '').toContain('[metapi][WARNING] 测试通知');
    expect(payload.content?.text || '').toContain('lark message');
  });
  it('retries only the selected notification channels', async () => {
    const { config } = await import('../config.js');
    config.webhookEnabled = true; config.webhookUrl = 'https://example.test/webhook';
    sendMailMock.mockResolvedValue({});
    const { sendNotification } = await import('./notifyService.js');
    const result = await sendNotification('retry', 'message', 'info', { bypassThrottle: true, channels: ['smtp'] });
    expect(result).toMatchObject({ attempted: 1, succeeded: 1, failed: 0 });
    expect(sendMailMock).toHaveBeenCalledOnce(); expect(fetchMock).not.toHaveBeenCalled();
  });

  it('keeps unavailable restricted retry channels failed while available channels succeed', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.webhookEnabled = true; config.webhookUrl = 'https://example.test/webhook';
    fetchMock.mockResolvedValue({ ok: true, status: 200 });
    const { sendNotification } = await import('./notifyService.js');
    expect(await sendNotification('retry', 'message', 'info', { bypassThrottle: true, channels: ['smtp', 'webhook'] }))
      .toMatchObject({ attempted: 1, succeeded: 1, failed: 1, failedChannels: ['smtp'] });
    expect(await sendNotification('retry', 'message', 'info', { bypassThrottle: true, channels: ['smtp'] }))
      .toMatchObject({ attempted: 0, succeeded: 0, failed: 1, failedChannels: ['smtp'] });
    config.smtpEnabled = true;
    sendMailMock.mockResolvedValue({});
    expect(await sendNotification('retry', 'message', 'info', { bypassThrottle: true, channels: ['smtp'] }))
      .toMatchObject({ succeeded: 1, failed: 0, failedChannels: [] });
  });

  it('routes ServerChan Max SendKey to max.ft07.com preserving case and trimming whitespace', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = '  scx-12345-AbCdEfGhIjKlMnOpQrStUvWx  ';

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 0 }),
    });

    const { resolveServerChanUrl, sendNotification } = await import('./notifyService.js');
    expect(resolveServerChanUrl('scx-12345-AbCdEfGhIjKlMnOpQrStUvWx'))
      .toBe('https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send');

    await sendNotification('测试通知', 'max-body', 'warning', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'https://12345.max.ft07.com/scx-12345-AbCdEfGhIjKlMnOpQrStUvWx.send',
      expect.objectContaining({
        redirect: 'manual',
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      }),
    );

    const requestInit = fetchMock.mock.calls[0]?.[1] as { body?: string };
    const params = new URLSearchParams(requestInit?.body || '');
    expect(params.get('title')).toBe('测试通知');
    expect(params.get('desp') || '').toContain('max-body');
    expect(params.get('desp') || '').toContain('Level: warning');
  });

  it('routes ServerChan 3 SendKey to push.ft07.com', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = 'sctp12345tAbCdEf';

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 0 }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'sc3-body', 'info', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'https://12345.push.ft07.com/send/sctp12345tAbCdEf.send',
      expect.objectContaining({
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      }),
    );

    const requestInit = fetchMock.mock.calls[0]?.[1] as { body?: string };
    const params = new URLSearchParams(requestInit?.body || '');
    expect(params.get('title')).toBe('测试通知');
    expect(params.get('desp') || '').toContain('sc3-body');
  });

  it('routes ServerChan Turbo SendKey to sctapi.ftqq.com', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = 'SCT12345TAbCdEf';

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 0 }),
    });

    const { sendNotification } = await import('./notifyService.js');
    await sendNotification('测试通知', 'turbo-body', 'info', { bypassThrottle: true, throwOnFailure: true });

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(fetchMock).toHaveBeenCalledWith(
      'https://sctapi.ftqq.com/SCT12345TAbCdEf.send',
      expect.objectContaining({
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      }),
    );
  });

  it.each([
    'scx-0-abc',
    'scx-abc-def',
    'scx-1-',
    'scx-1',
    'scx-123456789012345678901-abc',
    'sctpabc',
    'sctp12345',
    'sctp12345t',
  ])('rejects invalid ServerChan key %s without falling back or leaking the key', async (invalidKey) => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = invalidKey;

    const { sendNotification } = await import('./notifyService.js');

    let caughtError: Error | null = null;
    try {
      await sendNotification('测试通知', 'body', 'error', { bypassThrottle: true, throwOnFailure: true });
    } catch (error) {
      caughtError = error as Error;
    }

    expect(caughtError).toBeInstanceOf(Error);
    expect(caughtError?.message || '').not.toContain(invalidKey);
    expect(caughtError?.message || '').not.toContain('sctapi.ftqq.com');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('percent-encodes URI reserved characters in ServerChan SendKey path segments', async () => {
    const { resolveServerChanUrl } = await import('./notifyService.js');
    expect(resolveServerChanUrl('scx-12345-a/b?c#d')).toBe(
      `https://12345.max.ft07.com/${encodeURIComponent('scx-12345-a/b?c#d')}.send`,
    );
    expect(resolveServerChanUrl('sctp12345ta/b?c#d')).toBe(
      `https://12345.push.ft07.com/send/${encodeURIComponent('sctp12345ta/b?c#d')}.send`,
    );
  });

  it.each([
    { status: 200, body: { ok: false }, unknown: false },
    { status: 200, body: {}, unknown: true },
    { status: 200, body: { ok: 'true' }, unknown: true },
    { status: 502, body: { ok: false }, unknown: true },
  ])('Telegram 只有明确的拒绝才允许自动补发（%#）', async ({ status, body, unknown }) => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.telegramEnabled = true;
    config.telegramBotToken = 'fixture-token';
    config.telegramChatId = '123';
    fetchMock.mockResolvedValue(Response.json({ ...body, description: 'fixture-private' }, { status }));
    const { sendNotification } = await import('./notifyService.js');
    const result = await sendNotification('test', 'payload');
    expect(result.failedChannels).toEqual(['telegram']);
    expect(result.unconfirmedChannels ?? []).toEqual(unknown ? ['telegram'] : []);
    expect(JSON.stringify(result)).not.toContain('fixture-private');
    expect(JSON.stringify(result)).not.toContain('fixture-token');
    expect(fetchMock).toHaveBeenCalledOnce();
  });

  it('throws on empty ServerChan SendKey in resolveServerChanUrl', async () => {
    const { resolveServerChanUrl } = await import('./notifyService.js');
    expect(() => resolveServerChanUrl('')).toThrow();
    expect(() => resolveServerChanUrl('   ')).toThrow();
  });

  it.each([
    'sctp12345tAbCdEf',
    'scx-12345-AbCdEfGhIjKlMnOpQrStUvWx',
  ])('treats HTTP 200 with non-zero business code as failure for ServerChan key %s without leaking upstream text', async (serverChanKey) => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = serverChanKey;

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockResolvedValue({ code: 10001, error: 'invalid title upstream-secret-detail' }),
    });

    const { sendNotification } = await import('./notifyService.js');

    let caughtError: Error | null = null;
    try {
      await sendNotification('测试通知', 'body', 'info', { bypassThrottle: true, throwOnFailure: true });
    } catch (error) {
      caughtError = error as Error;
    }

    expect(caughtError).toBeInstanceOf(Error);
    expect(caughtError?.message || '').toContain('10001');
    expect(caughtError?.message || '').not.toContain('invalid title');
    expect(caughtError?.message || '').not.toContain('upstream-secret-detail');
    expect(caughtError?.message || '').not.toContain(serverChanKey);
  });

  it('keeps HTTP status and business code without echoing upstream text on ServerChan error response', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = 'scx-12345-AbCdEfGhIjKlMnOpQrStUvWx';

    fetchMock.mockResolvedValue({
      ok: false,
      status: 400,
      json: vi.fn().mockResolvedValue({ code: 20001, message: '[INPUT]标题不能为空 upstream-secret-detail' }),
    });

    const { sendNotification } = await import('./notifyService.js');

    let caughtError: Error | null = null;
    try {
      await sendNotification('测试通知', 'body', 'info', { bypassThrottle: true, throwOnFailure: true });
    } catch (error) {
      caughtError = error as Error;
    }

    expect(caughtError).toBeInstanceOf(Error);
    expect(caughtError?.message || '').toContain('400');
    expect(caughtError?.message || '').toContain('20001');
    expect(caughtError?.message || '').not.toContain('标题不能为空');
    expect(caughtError?.message || '').not.toContain('upstream-secret-detail');
  });

  it('treats HTTP 200 ServerChan response without a numeric business code as failure', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = 'scx-12345-AbCdEfGhIjKlMnOpQrStUvWx';

    fetchMock.mockResolvedValue({
      ok: true,
      status: 200,
      json: vi.fn().mockRejectedValue(new Error('unexpected non-json body')),
    });

    const { sendNotification } = await import('./notifyService.js');

    await expect(
      sendNotification('测试通知', 'body', 'info', { bypassThrottle: true, throwOnFailure: true }),
    ).rejects.toThrow(/通知发送失败/);
  });

  it('fails explicitly when ServerChan is enabled with a whitespace-only SendKey', async () => {
    const { config } = await import('../config.js');
    config.smtpEnabled = false;
    config.serverChanEnabled = true;
    config.serverChanKey = '   ';

    const { sendNotification } = await import('./notifyService.js');

    await expect(
      sendNotification('测试通知', 'body', 'info', { bypassThrottle: true, throwOnFailure: true }),
    ).rejects.toThrow(/通知发送失败：serverchan/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

});
