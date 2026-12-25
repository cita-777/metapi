import { describe, expect, it } from 'vitest';
import { account } from '@/testing/records';
import {
  connectionKind,
  connectionLabel,
  connectionLamp,
  connectionProblem,
  connectionState,
  connectionStatus,
  isUsable,
  needsCredentialRepair,
  shortReason,
} from './connectionState';
import type { ManagementAccount } from './resourceQueries';

const health = (state: string, reason = '') => ({ runtimeHealth: { state, reason, checkedAt: null } });
const stoppedSite = { site: { ...account().site, status: 'disabled' } };

describe('连接状态', () => {
  it.each<[string, Partial<ManagementAccount>, { lamp: string; problem: string; status: string; state: string; usable: boolean }]>([
    ['正常', {}, { lamp: 'on', problem: '', status: '可用', state: '可用', usable: true }],
    ['还没检测过', health('unknown'), { lamp: 'on', problem: '', status: '可用', state: '可用', usable: true }],
    ['变慢仍然能用', health('degraded', '响应偏慢'), { lamp: 'warn', problem: '响应偏慢', status: '响应偏慢', state: '异常', usable: true }],
    ['检测失败', health('unhealthy', '额度不足'), { lamp: 'error', problem: '额度不足', status: '额度不足', state: '异常', usable: false }],
    ['检测失败但没有原因', health('unhealthy'), { lamp: 'error', problem: '状态异常', status: '状态异常', state: '异常', usable: false }],
    ['凭据失效', { status: 'expired', ...health('healthy') }, { lamp: 'error', problem: '凭据已失效', status: '凭据已失效', state: '凭据失效', usable: false }],
    ['手动停用时不管检测结果', { status: 'disabled', ...health('unhealthy', '额度不足') }, { lamp: 'off', problem: '', status: '已停用', state: '已停用', usable: false }],
    ['所属站点停用', stoppedSite, { lamp: 'off', problem: '所属站点已停用', status: '所属站点已停用', state: '已停用', usable: false }],
  ])('%s', (_name, value, expected) => {
    const row = account(value);
    expect({
      lamp: connectionLamp(row),
      problem: connectionProblem(row),
      status: connectionStatus(row),
      state: connectionState(row),
      usable: isUsable(row),
    }).toEqual(expected);
  });
});

it.each([
  ['上游返回 HTTP 402：额度不足', '额度不足'],
  ['上游返回 HTTP 500: 稍后再试', '稍后再试'],
  ['额度不足', '额度不足'],
])('原因“%s”在卡片上写成“%s”', (problem, short) => {
  expect(shortReason(problem)).toBe(short);
});

it.each<[string, Partial<ManagementAccount>, string, string]>([
  ['和站点同名的 API Key', { displayName: '示例站' }, 'API Key', 'API Key'],
  ['同一站点的第二个', { displayName: '示例站 #2' }, 'API Key', 'API Key #2'],
  ['账号', { displayName: '示例站', credentialMode: 'session' }, '账号', '账号'],
  ['订阅账号', { displayName: '示例站 #3', credentialMode: 'session', oauthProvider: 'codex' }, '订阅账号', '订阅账号 #3'],
  ['自己起的名字原样显示', { displayName: '示例站备用' }, 'API Key', '示例站备用'],
])('连接名称：%s', (_name, value, kind, label) => {
  const row = account(value);
  expect(connectionKind(row)).toBe(kind);
  expect(connectionLabel(row, '示例站')).toBe(label);
});

it.each<[string, Partial<ManagementAccount>, boolean]>([
  ['凭据失效', { status: 'expired' }, true],
  ['模型刷新判定 API Key 无效', { status: 'active', ...health('unhealthy', '模型获取失败，API Key 已无效') }, true],
  ['其他异常原因', { status: 'active', ...health('unhealthy', '额度不足') }, false],
  ['手动停用', { status: 'disabled', ...health('unhealthy', '模型获取失败，API Key 已无效') }, false],
])('需要更新凭据：%s', (_name, value, expected) => {
  expect(needsCredentialRepair(account(value))).toBe(expected);
});
