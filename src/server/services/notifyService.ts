import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { errorMessage } from '../shared/errors.js';
import { fetch, type RequestInit } from 'undici';
import { config } from '../config.js';
import { withExplicitProxyRequestInit } from './siteProxy.js';
import nodemailer, { type Transporter } from 'nodemailer';
import {
  createNotificationSignature,
  evaluateNotificationThrottle,
  pruneNotificationThrottleState,
  type NotificationThrottleState,
} from './notificationThrottle.js';
import { formatLocalDateTime, getResolvedTimeZone } from './localTimeService.js';

export type NotificationChannel = 'webhook' | 'bark' | 'serverchan' | 'telegram' | 'smtp';

export type SendNotificationOptions = {
  channels?: readonly NotificationChannel[];
  bypassThrottle?: boolean;
  manualTest?: boolean;
  requireChannel?: boolean;
  throwOnFailure?: boolean;
};

export type NotificationDispatchResult = {
  throttled: boolean;
  disabled?: boolean;
  channels: Array<{ channel: NotificationChannel; attempted: boolean; succeeded: boolean; error: string | null }>;
  attempted: number;
  succeeded: number;
  failed: number;
  failedChannels: NotificationChannel[];
};

let cachedSmtpFingerprint = '';
let cachedTransporter: Transporter | null = null;
const notificationThrottleState = new Map<string, NotificationThrottleState>();

function getSmtpFingerprint() {
  return [
    config.smtpHost,
    config.smtpPort,
    config.smtpSecure ? '1' : '0',
    config.smtpUser,
    config.smtpPass,
    config.smtpFrom,
    config.smtpTo,
  ].join('|');
}

function getSmtpTransporter() {
  const fingerprint = getSmtpFingerprint();
  if (cachedTransporter && cachedSmtpFingerprint === fingerprint) {
    return cachedTransporter;
  }

  cachedTransporter = nodemailer.createTransport({
    host: config.smtpHost,
    port: config.smtpPort,
    secure: config.smtpSecure,
    connectionTimeout: 15_000,
    greetingTimeout: 15_000,
    socketTimeout: 15_000,
    auth: config.smtpUser
      ? {
        user: config.smtpUser,
        pass: config.smtpPass,
      }
      : undefined,
  });
  cachedSmtpFingerprint = fingerprint;
  return cachedTransporter;
}

function buildTimeFootnote(now: Date): string {
  const timeZone = getResolvedTimeZone();
  return [
    `Local Time: ${formatLocalDateTime(now)} (${timeZone})`,
    `UTC Time: ${now.toISOString()}`,
  ].join('\n');
}

function buildTelegramText(
  title: string,
  message: string,
  level: 'info' | 'warning' | 'error',
  timeFootnote: string,
): string {
  const maxTextLength = 3900;
  const raw = `[metapi][${level.toUpperCase()}] ${title}\n\n${message}\n\nLevel: ${level}\n${timeFootnote}`;
  if (raw.length <= maxTextLength) return raw;
  return `${raw.slice(0, maxTextLength)}\n\n...(truncated)`;
}

function isWeComBotWebhook(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.hostname === 'qyapi.weixin.qq.com' && parsed.pathname.includes('/cgi-bin/webhook/send');
  } catch {
    return false;
  }
}

function buildWeComText(
  title: string,
  message: string,
  level: 'info' | 'warning' | 'error',
  timeFootnote: string,
): string {
  const maxLength = 1900;
  const raw = `[metapi][${level.toUpperCase()}] ${title}\n\n${message}\n\n${timeFootnote}`;
  if (raw.length <= maxLength) return raw;
  return `${raw.slice(0, maxLength)}\n...(truncated)`;
}

function isFeishuBotWebhook(url: string): boolean {
  try {
    const parsed = new URL(url);
    return (
      (parsed.hostname === 'open.feishu.cn' || parsed.hostname === 'open.larksuite.com')
      && parsed.pathname.includes('/open-apis/bot/v2/hook/')
    );
  } catch {
    return false;
  }
}

function buildFeishuText(
  title: string,
  message: string,
  level: 'info' | 'warning' | 'error',
  timeFootnote: string,
): string {
  const maxLength = 3900;
  const raw = `[metapi][${level.toUpperCase()}] ${title}\n\n${message}\n\n${timeFootnote}`;
  if (raw.length <= maxLength) return raw;
  return `${raw.slice(0, maxLength)}\n...(truncated)`;
}

const SERVERCHAN_MAX_KEY_PATTERN = /^scx-([1-9][0-9]{0,19})-(.+)$/;
const SERVERCHAN_SC3_KEY_PATTERN = /^sctp(\d+)t(.+)$/;

export function resolveServerChanUrl(rawKey: string): string {
  const sendKey = String(rawKey || '').trim();
  if (!sendKey) {
    throw new Error('Server酱 SendKey 不能为空');
  }
  const encodedKey = encodeURIComponent(sendKey);
  if (sendKey.startsWith('scx-')) {
    const match = SERVERCHAN_MAX_KEY_PATTERN.exec(sendKey);
    if (!match) {
      throw new Error('Server酱 Max SendKey 格式无效，应为 scx-<uid>-<secret>');
    }
    return `https://${match[1]}.max.ft07.com/${encodedKey}.send`;
  }
  if (sendKey.startsWith('sctp')) {
    const match = SERVERCHAN_SC3_KEY_PATTERN.exec(sendKey);
    if (!match) {
      throw new Error('Server酱³ SendKey 格式无效，应为 sctp<uid>t<secret>');
    }
    return `https://${match[1]}.push.ft07.com/send/${encodedKey}.send`;
  }
  return `https://sctapi.ftqq.com/${encodedKey}.send`;
}

// 包括使用 GET 的 Bark 在内，每次请求都可能已投递。重定向要报告原状态，不能再次发送。
function notificationRequestOptions(): RequestInit {
  return { signal: AbortSignal.timeout(15_000), redirect: 'manual' };
}

export async function sendNotification(
  title: string,
  message: string,
  level: 'info' | 'warning' | 'error' = 'info',
  options: SendNotificationOptions = {},
): Promise<NotificationDispatchResult> {
  if (!config.notifyEnabled && !options.manualTest) return { disabled: true, throttled: false, attempted: 0, succeeded: 0, failed: 0, failedChannels: [], channels: [] };
  const now = new Date();
  const timeFootnote = buildTimeFootnote(now);
  const { bypassThrottle = false, requireChannel = false, throwOnFailure = false } = options;
  const cooldownMs = Math.max(0, Math.trunc(config.notifyCooldownSec)) * 1000;
  let resolvedMessage = message;
  if (!bypassThrottle && cooldownMs > 0) {
    const nowMs = Date.now();
    pruneNotificationThrottleState(notificationThrottleState, nowMs, Math.max(cooldownMs * 6, 600_000));
    const signature = createNotificationSignature(title, message, level);
    const decision = evaluateNotificationThrottle(notificationThrottleState, signature, nowMs, cooldownMs);
    if (!decision.shouldSend) {
      return {
        throttled: true,
        attempted: 0,
        succeeded: 0,
        failed: 0,
        failedChannels: [],
      channels: [],
      };
    }
    if (decision.mergedCount > 0) {
      resolvedMessage = `${message}\n\n[通知合并] 冷静期内已合并 ${decision.mergedCount} 条重复告警`;
    }
  }

  const tasks: Array<{ channel: NotificationChannel; run: () => Promise<unknown> }> = [];

  if (config.webhookEnabled && config.webhookUrl) {
    tasks.push(
      {
        channel: 'webhook',
        run: async () => {
          const isWeComWebhook = isWeComBotWebhook(config.webhookUrl);
          const isFeishuWebhook = isFeishuBotWebhook(config.webhookUrl);
          let body: string;
          if (isWeComWebhook) {
            body = JSON.stringify({
              msgtype: 'text',
              text: {
                content: buildWeComText(title, resolvedMessage, level, timeFootnote),
              },
            });
          } else if (isFeishuWebhook) {
            body = JSON.stringify({
              msg_type: 'text',
              content: {
                text: buildFeishuText(title, resolvedMessage, level, timeFootnote),
              },
            });
          } else {
            body = JSON.stringify({
              title,
              message: resolvedMessage,
              level,
              timestamp: now.toISOString(),
              localTime: formatLocalDateTime(now),
              timeZone: getResolvedTimeZone(),
            });
          }
          const response = await fetch(config.webhookUrl, {
            ...notificationRequestOptions(),
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body,
          });
          if (!response.ok) {
            throw new Error(`Webhook 响应状态 ${response.status}`);
          }
          if (isWeComWebhook) {
            let payload: { errcode?: number; errmsg?: string } | null = null;
            try {
              payload = await response.json() as { errcode?: number; errmsg?: string };
            } catch {
              throw new Error('企业微信 Webhook 返回了无效 JSON');
            }
            if (typeof payload?.errcode === 'number' && payload.errcode !== 0) {
              throw new Error(`企业微信 Webhook 返回错误 ${payload.errcode}: ${payload.errmsg || '未知错误'}`);
            }
          }
          if (isFeishuWebhook) {
            let payload: { code?: number; msg?: string } | null = null;
            try {
              payload = await response.json() as { code?: number; msg?: string };
            } catch {
              throw new Error('飞书 Webhook 返回了无效 JSON');
            }
            if (typeof payload?.code === 'number' && payload.code !== 0) {
              throw new Error(`飞书 Webhook 返回错误 ${payload.code}: ${payload.msg || '未知错误'}`);
            }
          }
        },
      },
    );
  }

  if (config.barkEnabled && config.barkUrl) {
    const barkBase = stripTrailingSlashes(config.barkUrl);
    const url = `${barkBase}/${encodeURIComponent(title)}/${encodeURIComponent(resolvedMessage)}?group=AllApiHub&level=${encodeURIComponent(level)}`;
    tasks.push({
      channel: 'bark',
      run: async () => {
        const response = await fetch(url, { method: 'GET', ...notificationRequestOptions() });
        if (!response.ok) {
          throw new Error(`Bark 响应状态 ${response.status}`);
        }
      },
    });
  }

  const serverChanKey = typeof config.serverChanKey === 'string' ? config.serverChanKey : '';
  if (config.serverChanEnabled && serverChanKey.length > 0) {
    const form = new URLSearchParams({
      title,
      desp: `${resolvedMessage}\n\nLevel: ${level}\n${timeFootnote}`,
    });
    tasks.push(
      {
        channel: 'serverchan',
        run: async () => {
          const url = resolveServerChanUrl(serverChanKey);
          const response = await fetch(url, {
            ...notificationRequestOptions(),
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: form.toString(),
          });
          let payload: { code?: unknown } | null = null;
          try {
            payload = await response.json() as { code?: unknown };
          } catch {
            payload = null;
          }
          const businessCode = typeof payload?.code === 'number' ? payload.code : null;
          if (!response.ok) {
            throw new Error(
              businessCode === null
                ? `Server酱响应状态 ${response.status}`
                : `Server酱响应状态 ${response.status}，业务码 ${businessCode}`,
            );
          }
          if (businessCode === null) {
            throw new Error('Server酱返回了无效响应');
          }
          if (businessCode !== 0) {
            throw new Error(`Server酱推送失败，业务码 ${businessCode}`);
          }
        },
      },
    );
  }

  if (config.telegramEnabled && config.telegramBotToken && config.telegramChatId) {
    const telegramApiBaseUrl = stripTrailingSlashes(config.telegramApiBaseUrl || 'https://api.telegram.org');
    const telegramApiUrl = `${telegramApiBaseUrl}/bot${config.telegramBotToken}/sendMessage`;
    const text = buildTelegramText(title, resolvedMessage, level, timeFootnote);
    const telegramMessageThreadId = Number.parseInt(config.telegramMessageThreadId.trim(), 10);
    tasks.push({
      channel: 'telegram',
      run: async () => {
        const telegramRequestInit = withExplicitProxyRequestInit(
          config.telegramUseSystemProxy ? config.systemProxyUrl : null,
          {
            method: 'POST',
            ...notificationRequestOptions(),
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              chat_id: config.telegramChatId,
              ...(Number.isFinite(telegramMessageThreadId) && telegramMessageThreadId > 0
                ? { message_thread_id: telegramMessageThreadId }
                : {}),
              text,
              disable_web_page_preview: true,
            }),
          },
        );
        const response = await fetch(telegramApiUrl, telegramRequestInit);
        if (!response.ok) {
          throw new Error(`Telegram 响应状态 ${response.status}`);
        }
        let payload: { ok?: boolean; description?: string } | null = null;
        try {
          payload = await response.json() as { ok?: boolean; description?: string };
        } catch {}
        if (payload?.ok === false) {
          throw new Error(payload.description || 'Telegram 返回失败');
        }
      },
    });
  }

  if (
    config.smtpEnabled &&
    config.smtpHost &&
    config.smtpPort > 0 &&
    config.smtpFrom &&
    config.smtpTo
  ) {
    const transporter = getSmtpTransporter();
    tasks.push(
      {
        channel: 'smtp',
        run: () => transporter.sendMail({
          from: config.smtpFrom,
          to: config.smtpTo,
          subject: `[metapi][${level.toUpperCase()}] ${title}`,
          text: `${resolvedMessage}\n\nLevel: ${level}\n${timeFootnote}`,
        }),
      },
    );
  }

  const selectedChannels = options.channels;
  const selectedTasks = selectedChannels ? tasks.filter((task) => selectedChannels.includes(task.channel)) : tasks;
  const unavailable = [...new Set(options.channels || [])].filter((channel) => !selectedTasks.some((task) => task.channel === channel));
  if (selectedTasks.length === 0 && unavailable.length === 0) {
    if (requireChannel || throwOnFailure) {
      throw new Error('未启用任何通知渠道，请先开启并保存至少一种通知方式');
    }
    return {
      throttled: false,
      attempted: 0,
      succeeded: 0,
      failed: 0,
      failedChannels: [],
      channels: [],
    };
  }

  const results = await Promise.all(selectedTasks.map(async (task) => {
    try {
      await task.run();
      return { channel: task.channel, ok: true as const, error: '' };
    } catch (error) {
      return {
        channel: task.channel,
        ok: false as const,
        error: `${task.channel}: ${sanitizeNotificationError(error)}`,
      };
    }
  }));

  const succeeded = results.filter((item) => item.ok).length;
  const failedResults = [...results.filter((item) => !item.ok), ...unavailable.map((channel) => ({ channel, error: '通知渠道未配置或已停用' }))];
  const failedChannels = failedResults.map((item) => item.channel);

  if (throwOnFailure && succeeded === 0 && failedResults.length > 0) {
    throw new Error(`通知发送失败：${failedResults[0].error}`);
  }

  return {
    throttled: false,
    attempted: results.length,
    succeeded,
    failed: failedResults.length,
    failedChannels,
    channels: [...results.map((item) => ({ channel: item.channel, attempted: true, succeeded: item.ok, error: item.ok ? null : item.error })), ...unavailable.map((channel) => ({ channel, attempted: false, succeeded: false, error: '通知渠道未配置或已停用' }))],
  };
}

function sanitizeNotificationError(error: unknown): string {
  const message = errorMessage(error, '通知投递失败');
  const providerCode = message.match(/(企业微信|飞书) Webhook 返回错误 (\d+)/);
  if (providerCode) return `${providerCode[1]} 返回错误 ${providerCode[2]}`;
  const httpStatus = message.match(/响应状态 (\d{3})/);
  const businessCode = message.match(/业务码 (\d+)/);
  if (httpStatus && businessCode) return `通知渠道响应 HTTP ${httpStatus[1]}（业务码 ${businessCode[1]}）`;
  if (httpStatus) return `通知渠道响应 HTTP ${httpStatus[1]}`;
  if (businessCode) return `通知渠道返回业务码 ${businessCode[1]}`;
  if (/timeout|timed out|ETIMEDOUT/i.test(message)) return '通知渠道连接超时';
  if (/ECONNREFUSED/.test(message)) return '通知渠道拒绝连接';
  if (/ENOTFOUND|EAI_AGAIN/.test(message)) return '通知渠道域名解析失败';
  return '通知渠道投递失败，请检查地址、凭据和服务端状态';
}
