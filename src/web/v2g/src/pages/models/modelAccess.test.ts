import { describe, expect, it } from 'vitest';
import { accessLamp, accessLamps, endpointLabel, splitModelName } from './modelAccess';
import type { ModelConnection } from './useModelsResources';

const connection = (value: Partial<ModelConnection>): ModelConnection => ({
  id: '1',
  name: 'user-1',
  site: '站点 1',
  siteId: '1',
  platform: 'new-api',
  type: '账号',
  status: 'ok',
  expired: false,
  siteOff: false,
  latency: null,
  balance: null,
  available: true,
  tokens: [],
  ...value,
});

describe('模型的连接', () => {
  it.each([
    [{}, 'on', '可用'],
    [{ available: false }, 'warn', '暂时不可用'],
    [{ available: false, siteOff: true }, 'warn', '站点已停用'],
    [{ status: 'off' as const, available: false }, 'off', '已停用'],
    [{ status: 'error' as const, expired: true, available: false }, 'error', '凭据已失效'],
  ])('%o 显示为 %s：%s', (value, state, status) => {
    expect(accessLamp(connection(value))).toEqual({ state, status });
  });

  it('能用的排在前面，停用的在最后；连接名和站点名相同时只写一次', () => {
    const lamps = accessLamps([
      connection({ id: 'off', status: 'off' }),
      connection({ id: 'expired', status: 'error', expired: true }),
      connection({ id: 'warn', available: false }),
      connection({ id: 'on', name: '站点 1' }),
    ]);
    expect(lamps.map((lamp) => lamp.id)).toEqual(['on', 'warn', 'expired', 'off']);
    expect(lamps[0]!.name).toBe('站点 1');
    expect(lamps[1]!.name).toBe('user-1，站点 1');
  });
});

it.each([
  ['vendor/model-a', ['vendor/', 'model-a']],
  ['hub/vendor/model-a', ['hub/vendor/', 'model-a']],
  ['model-a', ['', 'model-a']],
  ['model-a/', ['', 'model-a/']],
])('模型名 %s 分成前缀和名称', (name, parts) => {
  expect(splitModelName(name)).toEqual(parts);
});

it('没有收录的接口类型原样显示', () => {
  expect(endpointLabel('anthropic')).toBe('Messages');
  expect(endpointLabel('constructor')).toBe('constructor');
});
