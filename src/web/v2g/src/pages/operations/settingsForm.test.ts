import { describe, expect, it } from 'vitest';
import { BALANCE_CNY_PER_USD } from '../../../../../shared/officialBalance.js';
import { runtimeSettingsPatchSchema, runtimeSettingsSchema } from '../../../../domain/operationsContracts';
import { settings } from '../../demo/fixtures/settings';
import { NOTIFICATION_CHANNELS, RULE_FIELDS } from '../notifications/channels';
import { SETTINGS_FIELDS, sectionFromHash } from './settingsCatalog';
import { fieldError, readUnit, type SettingsField } from './settingsForm';

const field = (value: Partial<SettingsField>): SettingsField => ({
  key: 'workspaceName',
  label: '测试项',
  ...value,
});
const named = (key: string) =>
  [...SETTINGS_FIELDS, ...RULE_FIELDS, ...NOTIFICATION_CHANNELS.flatMap(({ fields, more = [] }) => [...fields, ...more])]
    .find((item) => item.key === key)!;

it('旧服务端缺少汇率时读取使用默认值，非法值仍拒绝，局部保存不补写汇率', () => {
  const { balanceCnyPerUsd, ...previous } = settings;
  expect(runtimeSettingsSchema.parse(previous)).toEqual({ ...previous, balanceCnyPerUsd: BALANCE_CNY_PER_USD.default });
  expect(runtimeSettingsSchema.parse({ ...previous, balanceCnyPerUsd: 7.25 }).balanceCnyPerUsd).toBe(7.25);
  for (const invalid of [String(balanceCnyPerUsd), null, Number.NaN, Infinity]) {
    expect(runtimeSettingsSchema.safeParse({ ...previous, balanceCnyPerUsd: invalid }).success).toBe(false);
  }
  expect(runtimeSettingsPatchSchema.parse({ notifyEnabled: true })).toEqual({ notifyEnabled: true });
});

describe('填写检查', () => {
  it.each<[string, Partial<SettingsField>, unknown, string | undefined]>([
    ['必填的文字留空', { required: true }, '  ', '不能为空'],
    ['选填的文字留空', {}, '', undefined],
    ['数字留空', { kind: 'number' }, '', '不能为空'],
    ['0 有特殊含义时可以留空', { kind: 'number', zero: '不限', min: 5 }, '', undefined],
    ['0 有特殊含义时不受最小值限制', { kind: 'number', zero: '不限', min: 5 }, '0', undefined],
    ['不是数字', { kind: 'number' }, '12a', '请填数字'],
    ['小数', { kind: 'number' }, '1.5', '请填整数'],
    ['允许小数', { kind: 'number', decimal: true }, '1.5', undefined],
    ['低于最小值', { kind: 'number', min: 2 }, '1', '不能小于 2'],
    ['超过最大值', { kind: 'number', max: 9 }, '10', '不能大于 9'],
    ['超出两头都有的范围', { kind: 'number', min: 1, max: 9 }, '10', '请填 1 到 9'],
    ['边界值', { kind: 'number', min: 1, max: 9 }, '9', undefined],
    ['权重是负数', { kind: 'weights' }, { costWeight: -1 }, '每一项都要填不小于 0 的数字'],
    ['权重没填完', { kind: 'weights' }, { costWeight: null }, '每一项都要填不小于 0 的数字'],
    ['权重可以是 0', { kind: 'weights' }, { costWeight: 0 }, undefined],
    ['时间表达式少一段', { kind: 'cron' }, '0 8 * *', '要写 5 段，用空格隔开'],
    ['时间表达式', { kind: 'cron' }, '0 8 * * *', undefined],
  ])('%s', (_, options, value, error) => {
    expect(fieldError(field(options), value)).toBe(error);
  });

  it.each<[string, string, string | undefined]>([
    ['systemProxyUrl', '127.0.0.1:7890', '以 http://、https:// 或 socks5:// 开头'],
    ['systemProxyUrl', 'socks5://127.0.0.1:7890', undefined],
    ['proxyToken', 'token-123456', '以 sk- 开头，至少 6 位'],
    ['proxyToken', 'sk-', '以 sk- 开头，至少 6 位'],
    ['proxyToken', 'sk-abc', undefined],
    ['workspaceName', '字'.repeat(81), '最多 80 个字'],
    ['webhookUrl', 'hook.example.test', '以 http:// 或 https:// 开头'],
    ['telegramBotToken', '123456', '中间要有冒号，例如 123456:ABC'],
    ['telegramMessageThreadId', '0', '请填正整数'],
    ['telegramMessageThreadId', '12', undefined],
  ])('%s 填写 %s', (key, value, error) => {
    expect(fieldError(named(key), value)).toBe(error);
  });

  it('带单位的数字按读得懂的单位说明范围', () => {
    expect(fieldError(named('proxyDebugMaxBodyBytes'), '10')).toBe('不能小于 1 KB');
  });

  it.each([
    ['2592000', '天'],
    ['5400', '分钟'],
    ['61', '秒'],
    ['', '秒'],
    ['12a', '秒'],
  ])('%s 秒用“%s”显示', (value, label) => {
    expect(readUnit(named('tokenRouterFailureCooldownMaxSec').units!, value).label).toBe(label);
  });
});

describe('设置目录', () => {
  it('服务器能保存的每一项设置，界面上都有地方填写', () => {
    const shown = new Set<string>([
      ...SETTINGS_FIELDS.map(({ key }) => key),
      ...RULE_FIELDS.map(({ key }) => key),
      ...NOTIFICATION_CHANNELS.flatMap(({ enabled, fields, more = [] }) => [
        enabled,
        ...[...fields, ...more].map(({ key }) => key),
      ]),
      // 通知页右上角的总开关，和保存时附带的“清除机密”。
      'notifyEnabled',
      'clearSecrets',
    ]);
    expect(Object.keys(runtimeSettingsPatchSchema.shape).filter((key) => !shown.has(key))).toEqual([]);
  });

  it.each([
    ['#request', 'request'],
    ['#update-center', 'update-center'],
    // 旧版的标签名。
    ['#network', 'general'],
    ['#admin', 'access'],
    ['#advanced', 'access'],
    ['', 'general'],
    ['#not-a-section', 'general'],
  ])('地址 %s 打开对应的分区', (hash, id) => {
    expect(sectionFromHash(hash).id).toBe(id);
  });
});
