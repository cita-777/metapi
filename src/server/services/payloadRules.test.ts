import { describe, expect, it } from 'vitest';
import { clientRequest } from '../../../test/fixtures/clients/index.mjs';
import { applyPayloadRules, createEmptyPayloadRulesConfig, normalizePayloadRulesConfig, parsePayloadRulesConfigInput } from './payloadRules.js';

it('同一正文可再次选路，默认、覆盖和过滤按顺序生效且不改动客户端历史', () => {
  const modelName = 'gemini-3.1-pro-preview';
  const { body } = clientRequest('geminiHistory', modelName);
  const models = [{ name: modelName }];
  const rules = normalizePayloadRulesConfig({
    default: [{ models, params: { 'generationConfig.temperature': 0.25, 'generationConfig.thinkingConfig.thinkingBudget': 1 } }],
    defaultRaw: [{ models, params: { 'generationConfig.temperature': '0.75' } }],
    override: [{ models, params: { 'contents.0.parts.0.text': 'short', 'generationConfig.topP': 0.3 } }],
    overrideRaw: [{ models, params: { 'generationConfig.topP': '0.5' } }],
    filter: [{ models, params: ['contents.0.parts.1', 'contents.1', 'contents.1.parts.0.functionResponse.id'] }],
  });
  const original = structuredClone(body);
  const changed = applyPayloadRules({ rules, modelName, payload: body });
  expect(changed.generationConfig).toEqual({ ...original.generationConfig, temperature: 0.25, topP: 0.5 });
  expect(changed.contents).toMatchObject([
    { parts: [{ text: 'short' }] },
    { parts: [{ functionResponse: { name: 'read' } }] },
  ]);
  expect(changed).not.toHaveProperty('contents.1.parts.0.functionResponse.id');
  expect(body).toEqual(original);
  expect(applyPayloadRules({ rules, modelName: 'other', payload: body })).toEqual(original);
});

describe('parsePayloadRulesConfigInput', () => {
  it('accepts CPA-style dashed raw keys and normalizes them to camelCase sections', () => {
    const result = parsePayloadRulesConfigInput({
      override: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            'reasoning.effort': 'high',
          },
        },
      ],
      'override-raw': [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            response_format: '{"type":"json_schema"}',
          },
        },
      ],
      filter: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: ['safety_identifier'],
        },
      ],
    });

    expect(result.success).toBe(true);
    if (!result.success) return;
    expect(result.normalized).toEqual({
      ...createEmptyPayloadRulesConfig(),
      override: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            'reasoning.effort': 'high',
          },
        },
      ],
      overrideRaw: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            response_format: '{"type":"json_schema"}',
          },
        },
      ],
      filter: [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: ['safety_identifier'],
        },
      ],
    });
  });

  it('rejects invalid raw JSON fragments', () => {
    const result = parsePayloadRulesConfigInput({
      'override-raw': [
        {
          models: [{ name: 'gpt-*', protocol: 'codex' }],
          params: {
            response_format: '{invalid-json',
          },
        },
      ],
    });

    expect(result).toEqual({
      success: false,
      message: 'Payload 规则 override-raw 第 1 条的 response_format 不是合法 JSON',
    });
  });

  it('rejects unknown sections so the settings UI cannot silently save ignored data', () => {
    const result = parsePayloadRulesConfigInput({
      override: [],
      unexpected: [],
    });

    expect(result).toEqual({
      success: false,
      message: 'Payload 规则包含未知分组：unexpected',
    });
  });
});
