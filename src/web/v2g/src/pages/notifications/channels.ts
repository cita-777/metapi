import {
  BellRing,
  Mail,
  MessageSquareText,
  Send,
  Webhook,
  type LucideIcon,
} from 'lucide-react';
import type { RuntimeSettingsView } from '../../../../domain/operationsContracts';
import type { api, RuntimeSettingsPayload } from '../../../../api';
import type { SettingsField } from '../operations/settingsForm';

type ChannelSwitch =
  | 'webhookEnabled'
  | 'telegramEnabled'
  | 'smtpEnabled'
  | 'barkEnabled'
  | 'serverChanEnabled';

export interface NotificationChannel {
  /** 服务器测试接口用的名称。 */
  id: NonNullable<Parameters<typeof api.settings.testNotification>[0]>;
  title: string;
  icon: LucideIcon;
  enabled: ChannelSwitch;
  fields: SettingsField[];
  more?: SettingsField[];
  /** 发到哪里，写在卡片上。还没有填完时为空。 */
  target: (settings: RuntimeSettingsView) => string;
  /** 移除这个渠道时要清空的内容。端口、API 地址这些有默认值的保留。 */
  forget: RuntimeSettingsPayload;
}

const httpUrl = (value: string) =>
  /^https?:\/\/\S+$/i.test(value) ? undefined : '以 http:// 或 https:// 开头';

/** 地址里可能带着密钥，只显示域名。 */
function hostOf(address: string) {
  try {
    return new URL(address).host;
  } catch {
    return '';
  }
}

export const NOTIFICATION_CHANNELS: readonly NotificationChannel[] = [
  {
    id: 'webhook',
    title: 'Webhook',
    icon: Webhook,
    enabled: 'webhookEnabled',
    target: ({ webhookUrl }) => hostOf(webhookUrl),
    forget: { webhookEnabled: false, webhookUrl: '' },
    fields: [
      {
        key: 'webhookUrl',
        label: '地址',
        required: true,
        placeholder: 'https://',
        hint: '可以填企业微信、飞书的群机器人地址',
        check: httpUrl,
      },
    ],
  },
  {
    id: 'telegram',
    title: 'Telegram',
    icon: Send,
    enabled: 'telegramEnabled',
    target: ({ telegramBotTokenMasked, telegramChatId }) =>
      telegramBotTokenMasked ? telegramChatId : '',
    forget: {
      telegramEnabled: false,
      telegramChatId: '',
      telegramMessageThreadId: '',
      clearSecrets: ['telegramBotToken'],
    },
    fields: [
      {
        key: 'telegramBotToken',
        label: '机器人 Token',
        kind: 'secret',
        required: true,
        placeholder: '123456:ABC…',
        hint: '向 @BotFather 发送 /newbot 获取',
        check: (value) => (value.includes(':') ? undefined : '中间要有冒号，例如 123456:ABC'),
      },
      {
        key: 'telegramChatId',
        label: 'Chat ID',
        required: true,
        placeholder: '-100… 或 @频道名',
        hint: '向 @userinfobot 查询，群组和频道要先加入机器人',
      },
    ],
    more: [
      {
        key: 'telegramMessageThreadId',
        label: '话题 ID',
        placeholder: '默认话题',
        check: (value) => (/^[1-9]\d*$/.test(value) ? undefined : '请填正整数'),
      },
      {
        key: 'telegramApiBaseUrl',
        label: 'API 地址',
        required: true,
        hint: '使用自建反向代理时修改',
        check: httpUrl,
      },
      { key: 'telegramUseSystemProxy', label: '使用系统代理', kind: 'boolean' },
    ],
  },
  {
    id: 'smtp',
    title: '邮件',
    icon: Mail,
    enabled: 'smtpEnabled',
    target: ({ smtpHost, smtpFrom, smtpTo }) => (smtpHost && smtpFrom ? smtpTo : ''),
    forget: {
      smtpEnabled: false,
      smtpHost: '',
      smtpUser: '',
      smtpFrom: '',
      smtpTo: '',
      clearSecrets: ['smtpPass'],
    },
    fields: [
      { key: 'smtpHost', label: 'SMTP 服务器', required: true, placeholder: 'smtp.example.com' },
      { key: 'smtpPort', label: '端口', kind: 'number', required: true, min: 1, max: 65535 },
      { key: 'smtpUser', label: '用户名', placeholder: 'metapi@example.com' },
      { key: 'smtpPass', label: '密码', kind: 'secret', placeholder: '多数邮箱要填授权码' },
      { key: 'smtpFrom', label: '发件人', required: true, placeholder: 'metapi@example.com' },
      { key: 'smtpTo', label: '收件人', required: true, placeholder: 'you@example.com' },
      {
        key: 'smtpSecure',
        label: '使用 SSL/TLS',
        kind: 'boolean',
        hint: '465 端口打开，587 端口关闭',
      },
    ],
  },
  {
    id: 'bark',
    title: 'Bark',
    icon: BellRing,
    enabled: 'barkEnabled',
    target: ({ barkUrl }) => hostOf(barkUrl),
    forget: { barkEnabled: false, barkUrl: '' },
    fields: [
      {
        key: 'barkUrl',
        label: '地址',
        required: true,
        placeholder: 'https://api.day.app/你的设备密钥',
        check: httpUrl,
      },
    ],
  },
  {
    id: 'serverchan',
    title: 'Server 酱',
    icon: MessageSquareText,
    enabled: 'serverChanEnabled',
    target: ({ serverChanKeyMasked }) => serverChanKeyMasked,
    forget: { serverChanEnabled: false, clearSecrets: ['serverChanKey'] },
    fields: [{ key: 'serverChanKey', label: 'SendKey', kind: 'secret', required: true }],
  },
];

/** 渠道之外，决定什么时候发的几项。 */
export const RULE_FIELDS: readonly SettingsField[] = [
  { key: 'notifyErrors', label: '请求失败', kind: 'boolean' },
  { key: 'notifyBalance', label: '余额低于', kind: 'boolean' },
  {
    key: 'notifyBalanceThresholdUsd',
    label: '余额低于多少',
    kind: 'number',
    unit: '美元',
    decimal: true,
    min: 0,
    when: (draft) => draft.notifyBalance === true,
  },
  {
    key: 'notifyCooldownSec',
    label: '相同通知的间隔',
    kind: 'number',
    unit: '秒',
    min: 1,
    zero: '每次都发',
  },
];
