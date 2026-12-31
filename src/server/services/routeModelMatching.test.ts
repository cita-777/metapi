import { describe, expect, it } from 'vitest';
import { channelSupportsRequestedModel, resolveMappedModel, resolveRouteModel } from './routeModelMatching.js';

describe('路由模型映射', () => {
  it('先找精确目标，其次按配置顺序匹配非空模式目标', () => {
    const mapping = {
      'claude-*': ' family ',
      'claude-sonnet-*': 'sonnet',
      'claude-sonnet-4-6': ' exact ',
      'claude-sonnet-4-7': ' ',
    };
    for (const input of [mapping, JSON.stringify(mapping)]) {
      expect(resolveMappedModel('claude-sonnet-4-6', input)).toBe('exact');
      expect(resolveMappedModel('claude-sonnet-4-7', input)).toBe('family');
      expect(resolveMappedModel('claude-sonnet-4-8', input)).toBe('family');
    }
  });

  it('无效配置或非字符串目标保留请求模型', () => {
    for (const mapping of ['[', 'null', '["wrong"]', { '*': 3 }, { '*': false }]) {
      expect(resolveMappedModel('model', mapping)).toBe('model');
    }
  });

  it('只在用显示名请求时采用通道来源，缺少来源时回退到映射', () => {
    const route = { displayName: ' group ', modelMapping: { '*': 'default' } };
    const group = resolveRouteModel('group', route);
    const direct = resolveRouteModel('model', route);
    const channel = { sourceModel: ' vendor/model ' };
    expect(group.modelFor({ channel })).toBe('vendor/model');
    expect(group.modelFor({ channel: { sourceModel: ' ' } })).toBe('default');
    expect(direct.modelFor({ channel })).toBe('default');
    expect(direct.sourceOrMappedModelFor({ channel })).toBe('vendor/model');
    expect(channelSupportsRequestedModel(channel.sourceModel, 'MODEL')).toBe(true);
    expect(channelSupportsRequestedModel(channel.sourceModel, 'other')).toBe(false);
  });
});
