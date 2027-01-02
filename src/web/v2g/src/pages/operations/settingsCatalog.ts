import { BALANCE_CNY_PER_USD } from '../../../../../shared/officialBalance.js';
import {
  Bug,
  CalendarClock,
  CircleArrowUp,
  Database,
  LockKeyhole,
  SlidersHorizontal,
  Waypoints,
  Wrench,
  type LucideIcon,
} from 'lucide-react';
import { crossProtocolFallbackHint, protocolRoutingOptions } from '../../../../domain/protocolRouting';
import { generateDownstreamSkKey } from '../../../../domain/generateDownstreamSkKey';
import type { SettingsDraft, SettingsField } from './settingsForm';

export interface SettingsSection {
  id: string;
  label: string;
  icon: LucideIcon;
  /** 每一组是一张纸面。没有字段的分区由自己的面板负责。 */
  groups: SettingsField[][];
  /** 收进“高级设置”。 */
  more?: SettingsField[];
}

const DURATION = [
  { label: '秒', factor: 1 },
  { label: '分钟', factor: 60 },
  { label: '小时', factor: 3600 },
  { label: '天', factor: 86400 },
];
const SIZE = [
  { label: '字节', factor: 1 },
  { label: 'KB', factor: 1024 },
  { label: 'MB', factor: 1024 * 1024 },
];

const cleansLogs = (draft: SettingsDraft) =>
  draft.logCleanupUsageLogsEnabled === true || draft.logCleanupProgramLogsEnabled === true;
const checksIn = (mode: 'cron' | 'interval') => (draft: SettingsDraft) =>
  draft.checkinEnabled === true && draft.checkinScheduleMode === mode;
const debugs = (draft: SettingsDraft) => draft.proxyDebugTraceEnabled === true;

const GENERAL: SettingsField[][] = [
  [
    {
      key: 'workspaceName',
      label: '工作区名称',
      required: true,
      check: (value) => (value.length > 80 ? '最多 80 个字' : undefined),
    },
    {
      key: 'systemProxyUrl',
      label: '系统代理',
      placeholder: 'http://127.0.0.1:7890',
      hint: '服务器不能直接访问上游时填写',
      check: (value) =>
        /^(https?|socks(4a?|5h?)?):\/\/\S+$/i.test(value)
          ? undefined
          : '以 http://、https:// 或 socks5:// 开头',
    },
  ],
  [
    { key: 'logCleanupUsageLogsEnabled', label: '自动清理使用日志', kind: 'boolean' },
    { key: 'logCleanupProgramLogsEnabled', label: '自动清理程序日志', kind: 'boolean' },
    {
      key: 'logCleanupRetentionDays',
      label: '日志保留多久',
      kind: 'number',
      unit: '天',
      min: 1,
      max: 3650,
      when: cleansLogs,
    },
    { key: 'logCleanupCron', label: '清理时间', kind: 'cron', when: cleansLogs },
  ],
];

const SCHEDULE: SettingsField[][] = [
  [
    {
      key: 'checkinEnabled',
      label: '自动签到',
      kind: 'boolean',
      hint: '只为开启了自动签到的连接签到',
    },
    {
      key: 'checkinScheduleMode',
      label: '签到方式',
      options: [
        { value: 'cron', label: '固定时间' },
        { value: 'interval', label: '每隔一段时间' },
      ],
      when: (draft) => draft.checkinEnabled === true,
    },
    { key: 'checkinCron', label: '签到时间', kind: 'cron', when: checksIn('cron') },
    {
      key: 'checkinIntervalHours',
      label: '签到间隔',
      kind: 'number',
      unit: '小时',
      min: 1,
      max: 24,
      when: checksIn('interval'),
    },
  ],
  [
    { key: 'balanceRefreshCron', label: '刷新余额和模型', kind: 'cron' },
    {
      key: 'balanceCnyPerUsd',
      label: '每 1 美元兑换人民币',
      kind: 'number',
      decimal: true,
      min: BALANCE_CNY_PER_USD.min,
      max: BALANCE_CNY_PER_USD.max,
      hint: '用于折算人民币余额，下次刷新余额后生效',
    },
  ],
  [
    {
      key: 'modelAvailabilityProbeEnabled',
      label: '后台检测模型是否可用',
      kind: 'boolean',
      confirm: {
        title: '开启后台检测？',
        description:
          '会定期向所有启用的连接发送检测请求，产生少量费用。部分中转站把批量检测视为异常行为，可能停用你的账号，请先确认都允许。',
        label: '我已确认，开启',
      },
    },
  ],
];

const REQUEST: SettingsField[][] = [
  [
    {
      key: 'defaultRoutePreset',
      label: '新建路由的默认偏好',
      options: [
        { value: 'balanced', label: '均衡' },
        { value: 'stable', label: '稳定优先' },
        { value: 'cost', label: '成本优先' },
      ],
    },
    { key: 'protocolRoutingMode', label: '协议选路', options: protocolRoutingOptions },
    {
      key: 'proxyMaxChannelAttempts',
      label: '最多尝试几条通道',
      kind: 'number',
      unit: '条',
      min: 1,
      hint: '填 1 时失败后不换通道',
    },
  ],
  [
    {
      key: 'proxyRequestTimeoutSec',
      label: '请求总超时',
      kind: 'number',
      unit: '秒',
      min: 5,
      max: 600,
      zero: '不限',
      hint: '包含完整的流式输出',
    },
    {
      key: 'proxyFirstByteTimeoutSec',
      label: '首字超时',
      kind: 'number',
      unit: '秒',
      min: 1,
      zero: '不限',
      hint: '超时没有输出就换通道',
    },
    {
      key: 'proxyGlobalConcurrencyLimit',
      label: '全局并发上限',
      kind: 'number',
      min: 1,
      max: 1000,
      zero: '不限',
    },
  ],
  [
    { key: 'proxyEmptyContentFailEnabled', label: '空内容按失败处理', kind: 'boolean' },
    {
      key: 'proxyErrorKeywords',
      label: '上游错误关键词',
      kind: 'list',
      placeholder: '每行一个',
      hint: '返回内容包含这些词时按失败处理',
    },
  ],
];

const REQUEST_MORE: SettingsField[] = [
  {
    key: 'proxySessionChannelConcurrencyLimit',
    label: '会话通道并发上限',
    kind: 'number',
    min: 1,
    zero: '不限',
    hint: '用于登录会话和 OAuth 连接',
  },
  {
    key: 'proxySessionChannelQueueWaitMs',
    label: '排队等待',
    kind: 'number',
    unit: '毫秒',
    min: 1,
    zero: '不等',
    hint: '达到并发上限时最多等多久',
  },
  {
    key: 'tokenRouterFailureCooldownMaxSec',
    label: '失败冷却上限',
    kind: 'number',
    units: DURATION,
    min: 1,
    hint: '通道连续失败后最长暂停多久',
  },
  {
    key: 'routingFallbackUnitCost',
    label: '默认单价',
    kind: 'number',
    decimal: true,
    min: 0.000001,
    hint: '模型没有价格信息时，用来比较成本',
  },
  {
    key: 'routingWeights',
    label: '全局路由权重',
    kind: 'weights',
    hint: '数值越大，对选路的影响越大',
  },
  {
    key: 'codexUpstreamWebsocketEnabled',
    label: 'Responses 上游使用 WebSocket',
    kind: 'boolean',
    hint: '客户端需使用 WebSocket。除 Codex 外，普通 API Key 站点还需开启「同协议时保留原始内容」',
  },
  {
    key: 'responsesCompactFallbackToResponsesEnabled',
    label: 'Compact 不可用时改用普通 Responses',
    kind: 'boolean',
  },
  { key: 'disableCrossProtocolFallback', label: '失败时不换用其他协议', kind: 'boolean', hint: crossProtocolFallbackHint },
  {
    key: 'payloadRules',
    label: 'Payload 规则',
    kind: 'rules',
    hint: '按模型改写发给上游的请求参数',
  },
];

const ACCESS: SettingsField[][] = [
  [
    {
      key: 'adminIpAllowlist',
      label: '管理端 IP 白名单',
      kind: 'list',
      placeholder: '每行一个 IP 或 IPv4 网段，留空不限制',
    },
  ],
  [
    {
      key: 'proxyToken',
      label: '全局访问令牌',
      kind: 'secret',
      hint: '不受模型和额度限制',
      generate: () => generateDownstreamSkKey('sk-'),
      check: (value) =>
        value.startsWith('sk-') && value.length >= 6 ? undefined : '以 sk- 开头，至少 6 位',
    },
    {
      key: 'globalAllowedModels',
      label: '全局模型白名单',
      kind: 'models',
      placeholder: '不限',
    },
    {
      key: 'globalBlockedBrands',
      label: '屏蔽的品牌',
      kind: 'brands',
      placeholder: '不屏蔽',
    },
  ],
];

const DEBUG: SettingsField[][] = [
  [
    {
      key: 'proxyDebugTraceEnabled',
      label: '记录代理调试信息',
      kind: 'boolean',
      hint: '在使用日志的“调试记录”里查看',
    },
  ],
  [
    { key: 'proxyDebugCaptureHeaders', label: '记录请求头', kind: 'boolean', when: debugs },
    {
      key: 'proxyDebugCaptureBodies',
      label: '记录请求和响应正文',
      kind: 'boolean',
      when: debugs,
      hint: '会保存完整的对话内容，排查完请关闭',
    },
    {
      key: 'proxyDebugCaptureStreamChunks',
      label: '记录流式分片',
      kind: 'boolean',
      when: debugs,
    },
  ],
  [
    { key: 'proxyDebugTargetModel', label: '只记录这个模型', when: debugs, placeholder: '全部' },
    {
      key: 'proxyDebugTargetClientKind',
      label: '只记录这种客户端',
      when: debugs,
      placeholder: '全部',
    },
    {
      key: 'proxyDebugTargetSessionId',
      label: '只记录这个会话 ID',
      when: debugs,
      placeholder: '全部',
    },
  ],
  [
    {
      key: 'proxyDebugRetentionHours',
      label: '记录保留多久',
      kind: 'number',
      unit: '小时',
      min: 1,
      when: debugs,
    },
    {
      key: 'proxyDebugMaxBodyBytes',
      label: '单条正文上限',
      kind: 'number',
      units: SIZE,
      min: 1024,
      when: debugs,
    },
  ],
];

export const SETTINGS_SECTIONS: readonly SettingsSection[] = [
  { id: 'general', label: '通用', icon: SlidersHorizontal, groups: GENERAL },
  { id: 'schedule', label: '定时任务', icon: CalendarClock, groups: SCHEDULE },
  { id: 'request', label: '路由与请求', icon: Waypoints, groups: REQUEST, more: REQUEST_MORE },
  { id: 'access', label: '访问与安全', icon: LockKeyhole, groups: ACCESS },
  { id: 'debug', label: '代理调试', icon: Bug, groups: DEBUG },
  { id: 'update-center', label: '更新中心', icon: CircleArrowUp, groups: [] },
  { id: 'database', label: '数据库', icon: Database, groups: [] },
  { id: 'maintenance', label: '维护', icon: Wrench, groups: [] },
];

export const fieldsOf = ({ groups, more = [] }: SettingsSection): SettingsField[] => [
  ...groups.flat(),
  ...more,
];

export const SETTINGS_FIELDS: readonly SettingsField[] = SETTINGS_SECTIONS.flatMap(fieldsOf);

/** 旧版的标签名。收藏和其他页面里的旧地址仍能打开对应的分区。 */
const RENAMED: Record<string, string> = { network: 'general', admin: 'access', advanced: 'access' };

export function sectionFromHash(hash: string): SettingsSection {
  const id = hash.replace(/^#/, '');
  const section = SETTINGS_SECTIONS.find((item) => item.id === (RENAMED[id] ?? id));
  return section ?? SETTINGS_SECTIONS[0]!;
}
