import { describe, expect, it } from 'vitest';
import { applyPayloadRules, normalizePayloadRulesConfig } from '../../server/services/payloadRules.js';
import { createVisualPayloadRule, payloadRulesToVisualRules, visualRulesToPayloadRules } from './payloadRulesVisual.js';

function roundTrip(config: Record<string, unknown>) {
  const result = visualRulesToPayloadRules(payloadRulesToVisualRules(config));
  if (!result.success) throw new Error(result.message);
  return result.value;
}

const apply = (config: Record<string, unknown>, payload: Record<string, unknown> = {}) =>
  applyPayloadRules({ rules: normalizePayloadRulesConfig(config), payload, modelName: 'gpt-4' });

const model = (name: string) => [{ name }];

describe('逐条编辑 Payload 规则', () => {
  it.each([
    ['覆盖规则匹配范围重叠', {
      override: [
        { models: model('gpt-*'), params: { temperature: 0.1 } },
        { models: model('gpt-4'), params: { temperature: 0.5 } },
        { models: model('gpt-*'), params: { temperature: 0.9 } },
      ],
    }, {}, { temperature: 0.9 }],
    ['原始覆盖规则匹配范围重叠', {
      'override-raw': [
        { models: model('gpt-*'), params: { stop: '["a"]' } },
        { models: model('gpt-4'), params: { stop: '["b"]' } },
        { models: model('gpt-*'), params: { stop: '["c"]' } },
      ],
    }, {}, { stop: ['c'] }],
    ['同一匹配重复设置默认值', {
      default: [
        { models: model('gpt-*'), params: { temperature: 0.1 } },
        { models: model('gpt-*'), params: { temperature: 0.9 } },
      ],
    }, {}, { temperature: 0.1 }],
    ['先改字段、再整体替换、再改字段', {
      override: [
        { models: model('gpt-*'), params: { 'reasoning.effort': 'low' } },
        { models: model('gpt-*'), params: { reasoning: { summary: 'auto' } } },
        { models: model('gpt-*'), params: { 'reasoning.effort': 'high' } },
      ],
    }, {}, { reasoning: { summary: 'auto', effort: 'high' } }],
    ['重复删除数组的第一项', {
      filter: [
        { models: model('gpt-*'), params: ['stop.0'] },
        { models: model('gpt-*'), params: ['stop.0'] },
      ],
    }, { stop: ['a', 'b', 'c'] }, { stop: ['c'] }],
  ])('%s：保存后生效的参数不变', (_name, config, payload, expected) => {
    expect(apply(config, payload)).toEqual(expected);
    expect(apply(roundTrip(config), payload)).toEqual(expected);
  });

  it('相邻且匹配相同的规则仍合并成一条', () => {
    const rule = (path: string) => createVisualPayloadRule({ action: 'override', modelPattern: 'gpt-*', path, value: '1', valueMode: 'json' });
    expect(visualRulesToPayloadRules([rule('a'), rule('b')])).toMatchObject({
      success: true,
      value: { override: [{ models: model('gpt-*'), params: { a: 1, b: 1 } }] },
    });
  });
});
