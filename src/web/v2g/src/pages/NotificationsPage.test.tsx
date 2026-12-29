// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderPage, server, setupPageTests } from '@/testing/page';
import type { RuntimeSettingsView } from '../../../domain/operationsContracts';
import { settings as base } from '../demo/fixtures/settings';
import NotificationsPage from './NotificationsPage';

setupPageTests();

const RUNTIME = 'POST /api/trpc/settings.save';
const TEST = 'POST /api/trpc/settings.testNotification';
let stored: RuntimeSettingsView;

function serve(change: Partial<RuntimeSettingsView> = {}) {
  stored = {
    ...base,
    notifyEnabled: true,
    telegramApiBaseUrl: 'https://api.telegram.example.test',
    smtpPort: 587,
    ...change,
  };
  server.on({
    'GET /api/trpc/settings.read': () => stored,
    [RUNTIME]: ({ body }: { body: Partial<RuntimeSettingsView> & { clearSecrets?: string[]; telegramBotToken?: string } }) => {
      const { clearSecrets = [], telegramBotToken, ...plain } = body;
      stored = {
        ...stored,
        ...plain,
        ...(telegramBotToken ? { telegramBotTokenMasked: '1234****wxyz' } : {}),
        ...Object.fromEntries(clearSecrets.map((key) => [`${key}Masked`, ''])),
      };
      const fields = Object.keys(body).filter(key => key !== 'clearSecrets');
      fields.push(...clearSecrets);
      return {
        success: true, message: '设置已保存', persistedFields: fields,
        application: { state: 'applied', appliedFields: fields, pendingFields: [], restartRequired: false },
      };
    },
  });
}

const saved = () => server.requests(RUNTIME).map(({ body }) => body);
const openChannel = async (name: string) => {
  fireEvent.click(await screen.findByRole('button', { name: new RegExp(`^${name}`) }));
  return within(await screen.findByRole('dialog', { name }));
};
// 说明写在名称后面，按开头匹配。
const type = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(new RegExp(`^${label}`)), { target: { value } });
const closed = (name: string) =>
  waitFor(() => expect(screen.queryByRole('dialog', { name })).toBeNull());
const telegram: Partial<RuntimeSettingsView> = {
  telegramEnabled: true,
  telegramBotTokenMasked: '1234****wxyz',
  telegramChatId: '-1001234',
  telegramMessageThreadId: '7',
};

beforeEach(() => serve());

describe('通知渠道', () => {
  it('一个渠道都没填时提醒通知发不出去；关掉自动发送就不用提醒', async () => {
    renderPage(<NotificationsPage />);
    expect(await screen.findByText('还没有打开任何渠道，通知发不出去')).toBeTruthy();
    expect(screen.getAllByText('未设置')).toHaveLength(5);
    fireEvent.click(screen.getByRole('switch', { name: '自动发送' }));
    await waitFor(() => expect(screen.queryByText(/通知发不出去/)).toBeNull());
    expect(saved()).toEqual([{ notifyEnabled: false }]);
  });

  it('第一次填完直接启用', async () => {
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Webhook');
    type('地址', 'https://hook.example.test/send');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await closed('Webhook');
    expect(saved()).toEqual([{ webhookUrl: 'https://hook.example.test/send', webhookEnabled: true }]);
    expect(screen.getByRole('switch', { name: '启用 Webhook' }).getAttribute('aria-checked')).toBe('true');
    // 地址里可能有密钥，只显示域名。
    expect(screen.getByText('hook.example.test')).toBeTruthy();
  });

  it('停用的渠道改内容时不会自动打开', async () => {
    serve({ webhookUrl: 'https://hook.example.test/a', webhookEnabled: false });
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Webhook');
    expect(editor.queryByRole('button', { name: '发送测试' })).toBeNull();
    type('地址', 'https://hook.example.test/b');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await closed('Webhook');
    expect(saved()).toEqual([{ webhookUrl: 'https://hook.example.test/b' }]);
  });

  it('必填的没填或格式不对时逐项说明，不保存', async () => {
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Telegram');
    type('机器人 Token', '123456');
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    expect(await editor.findByText('中间要有冒号，例如 123456:ABC')).toBeTruthy();
    expect(editor.getByText('不能为空')).toBeTruthy();
    expect(saved()).toEqual([]);
  });

  it('渠道保存后仍有调度待生效时，说明原因，不发送测试也不重复保存', async () => {
    serve({ ...telegram, pendingFields: ['checkinCron'], restartRequired: true });
    server.on({
      [RUNTIME]: () => {
        stored = { ...stored, telegramChatId: '-1004567' };
        return {
          success: false, message: '设置已保存，部分设置待生效', persistedFields: ['telegramChatId'],
          application: { state: 'pending', appliedFields: ['telegramChatId'], pendingFields: ['checkinCron'], restartRequired: true },
        };
      },
    });
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Telegram');
    type('Chat ID', '-1004567');
    fireEvent.click(editor.getByRole('button', { name: '发送测试' }));
    await waitFor(() => expect(editor.getByRole('button', { name: '发送测试' }).hasAttribute('disabled')).toBe(false));
    expect(editor.getByText('设置已保存，部分设置待生效')).toBeTruthy();
    expect(server.writes()).toEqual([RUNTIME]);
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await closed('Telegram');
    expect(saved()).toEqual([{ telegramChatId: '-1004567' }]);
  });

  it('发送测试先保存，只测当前渠道', async () => {
    server.on({
      [TEST]: {
        success: true,
        message: 'ok',
        attempted: 1,
        succeeded: 1,
        failed: 0,
        channels: [{ channel: 'telegram', attempted: true, succeeded: true, error: null }],
      },
    });
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Telegram');
    type('机器人 Token', '123456:ABC');
    type('Chat ID', '-1001234');
    fireEvent.click(editor.getByRole('button', { name: '发送测试' }));
    expect(await screen.findByText('已发送，请查收')).toBeTruthy();
    expect(server.writes()).toEqual(['POST /api/trpc/settings.save', 'POST /api/trpc/settings.testNotification']);
    expect(saved()[0]).toEqual({
      telegramBotToken: '123456:ABC',
      telegramChatId: '-1001234',
      telegramEnabled: true,
    });
    expect(server.requests(TEST)[0]!.body).toEqual({ channel: 'telegram' });
    // 测试以后抽屉还开着，方便继续改。
    expect(screen.getByRole('dialog', { name: 'Telegram' })).toBeTruthy();
  });

  it('测试没发出去时写明原因', async () => {
    serve(telegram);
    server.on({
      [TEST]: {
        success: false,
        message: '发送失败',
        attempted: 1,
        succeeded: 0,
        failed: 1,
        channels: [{ channel: 'telegram', attempted: true, succeeded: false, error: 'telegram: chat not found' }],
      },
    });
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Telegram');
    fireEvent.click(editor.getByRole('button', { name: '发送测试' }));
    expect(await editor.findByText('没有发送成功：站点返回了无法识别的错误')).toBeTruthy();
    fireEvent.click(editor.getByRole('button', { name: '查看原文' }));
    expect(editor.getByText('没有发送成功：chat not found')).toBeTruthy();
  });

  it('移除渠道要确认，确认后清空内容和密钥，变回未设置', async () => {
    serve(telegram);
    renderPage(<NotificationsPage />);
    const editor = await openChannel('Telegram');
    // 必填的密钥单独清除会保存不了，只能整个移除。
    expect(editor.queryByRole('button', { name: /^清除/ })).toBeNull();
    fireEvent.click(editor.getByRole('button', { name: '移除' }));
    const confirm = await screen.findByRole('dialog', { name: '移除 Telegram？' });
    expect(saved()).toEqual([]);
    fireEvent.click(within(confirm).getByRole('button', { name: '移除' }));
    await closed('Telegram');
    expect(saved()).toEqual([
      {
        telegramEnabled: false,
        telegramChatId: '',
        telegramMessageThreadId: '',
        clearSecrets: ['telegramBotToken'],
      },
    ]);
    await waitFor(() => expect(screen.getAllByText('未设置')).toHaveLength(5));
  });

  it('选填的密钥可以清除，也可以撤销', async () => {
    serve({
      smtpEnabled: true,
      smtpHost: 'smtp.example.test',
      smtpFrom: 'from@example.test',
      smtpTo: 'to@example.test',
      smtpPassMasked: 'ab****yz',
    });
    renderPage(<NotificationsPage />);
    const editor = await openChannel('邮件');
    const password = editor.getByLabelText('密码');
    expect(password.getAttribute('placeholder')).toBe('ab****yz');
    fireEvent.click(editor.getByRole('button', { name: '清除密码' }));
    expect(password.getAttribute('placeholder')).toBe('保存后清除');
    expect(password).toHaveProperty('disabled', true);
    fireEvent.click(editor.getByRole('button', { name: '撤销清除密码' }));
    expect(password).toHaveProperty('disabled', false);
    fireEvent.click(editor.getByRole('button', { name: '清除密码' }));
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    await closed('邮件');
    expect(saved()).toEqual([{ clearSecrets: ['smtpPass'] }]);
  });

  it('卡片上的开关立即生效', async () => {
    serve(telegram);
    renderPage(<NotificationsPage />);
    fireEvent.click(await screen.findByRole('switch', { name: '启用 Telegram' }));
    expect(await screen.findByText('已停用 Telegram')).toBeTruthy();
    expect(saved()).toEqual([{ telegramEnabled: false }]);
  });
});

describe('什么时候发', () => {
  it('打开余额提醒才填金额；间隔留空就是每次都发', async () => {
    serve({ ...telegram, notifyCooldownSec: 300 });
    renderPage(<NotificationsPage />);
    const balance = await screen.findByRole('switch', { name: '余额低于' });
    expect(screen.queryByRole('textbox', { name: '余额低于多少' })).toBeNull();
    fireEvent.click(balance);
    const inputs = within(screen.getByRole('region', { name: '什么时候发' })).getAllByRole('textbox');
    expect(inputs).toHaveLength(2);
    fireEvent.change(inputs[0]!, { target: { value: '2.5' } });
    fireEvent.change(inputs[1]!, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: '保存' }));
    await waitFor(() =>
      expect(saved()).toEqual([
        { notifyBalance: true, notifyBalanceThresholdUsd: 2.5, notifyCooldownSec: 0 },
      ]),
    );
  });

  it('关闭自动发送时不显示发送条件', async () => {
    serve({ notifyEnabled: false });
    renderPage(<NotificationsPage />);
    await screen.findByRole('region', { name: '发到哪里' });
    expect(screen.queryByRole('region', { name: '什么时候发' })).toBeNull();
  });
});
