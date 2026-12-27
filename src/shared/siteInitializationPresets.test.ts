import { describe, expect, it } from 'vitest';

import {
  detectSiteInitializationPreset,
  getSiteInitializationPreset,
  listSiteInitializationPresets,
} from './siteInitializationPresets.js';

const aliyun = ['qwen3.7-plus', 'qwen3.6-plus', 'qwen3.5-plus', 'glm-5'];
const zhipu = ['glm-5.4', 'glm-5.3', 'glm-5.3-flash'];
const deepseek = ['deepseek-flash', 'deepseek-v4-pro'];
const kimi = ['kimi-k3.1-pro', 'kimi-k3'];
const minimax = ['MiniMax-M4', 'MiniMax-M3.1-Flash'];
const modelscope = ['Qwen/Qwen3.5-397B-A17B', 'deepseek-ai/DeepSeek-V4-Pro'];
const doubao = ['ark-code-latest', 'doubao-seed-2.1-pro', 'doubao-seed-2.1-lite'];

const presets = [
  ['codingplan-openai', 'openai', 'https://coding.dashscope.aliyuncs.com/v1', true, aliyun],
  ['codingplan-claude', 'claude', 'https://coding.dashscope.aliyuncs.com/apps/anthropic', true, aliyun],
  ['zhipu-coding-plan-openai', 'openai', 'https://open.bigmodel.cn/api/coding/paas/v4', true, zhipu],
  ['zhipu-coding-plan-claude', 'claude', 'https://open.bigmodel.cn/api/anthropic', true, zhipu],
  ['deepseek-openai', 'openai', 'https://api.deepseek.com/v1', true, deepseek],
  ['deepseek-claude', 'claude', 'https://api.deepseek.com/anthropic', true, deepseek],
  ['moonshot-openai', 'openai', 'https://api.moonshot.cn/v1', false, kimi],
  ['moonshot-claude', 'claude', 'https://api.moonshot.cn/anthropic', true, kimi],
  ['moonshot-intl-openai', 'openai', 'https://api.moonshot.ai/v1', false, kimi],
  ['moonshot-intl-claude', 'claude', 'https://api.moonshot.ai/anthropic', true, kimi],
  ['minimax-openai', 'openai', 'https://api.minimax.cn/v1', false, minimax],
  ['minimax-claude', 'claude', 'https://api.minimax.cn/anthropic', false, minimax],
  ['modelscope-openai', 'openai', 'https://api-inference.modelscope.cn/v1', false, modelscope],
  ['modelscope-claude', 'claude', 'https://api-inference.modelscope.cn', true, modelscope],
  ['doubao-coding-openai', 'openai', 'https://ark.cn-beijing.volces.com/api/coding/v3', true, doubao],
  ['openrouter', 'openrouter', 'https://openrouter.ai/api/v1', false, []],
  ['orcarouter-openai', 'orcarouter', 'https://api.orcarouter.ai/v1', false, ['orcarouter/auto']],
  ['infistar-openai', 'openai', 'https://infistar.cc/v1', false, ['qwen-plus']],
  ['cheaperinference-openai', 'cheaperinference', 'https://api.cheaperinference.com/v1', false, ['gpt-5.4-mini']],
  ['nodecode-openai', 'nodecode', 'https://api.nodecode.ai/v1', false, ['nodecode-cyber-v1']],
] as const;

describe('siteInitializationPresets', () => {
  it('保留全部预设 ID', () => {
    expect(listSiteInitializationPresets().map(({ id }) => id).sort()).toEqual(presets.map(([id]) => id).sort());
  });

  it.each(presets)('%s 的新建默认值和地址识别', (id, platform, defaultUrl, recommendedSkipModelFetch, recommendedModels) => {
    expect(getSiteInitializationPreset(id)).toMatchObject({
      id, platform, defaultUrl, initialSegment: 'apikey', recommendedSkipModelFetch, recommendedModels,
    });
    // 智谱的通用 Claude 入口单看地址无法区分标准 API 和编程套餐。
    const detected = detectSiteInitializationPreset(defaultUrl + '/');
    if (id === 'zhipu-coding-plan-claude') expect(detected).toBeNull();
    else expect(detected).toMatchObject({ id, platform });
    expect(detectSiteInitializationPreset(defaultUrl, platform)?.id).toBe(id);
  });

  it.each(['api.minimax.cn', 'api.minimaxi.com'])('识别 %s 的两个入口和可归一化的地址', (host) => {
    for (const path of ['', '/v1/models', '/v1/chat/completions']) {
      expect(detectSiteInitializationPreset('https://' + host + path, 'openai')?.id).toBe('minimax-openai');
    }
    expect(detectSiteInitializationPreset('https://' + host + '/v1')?.id).toBe('minimax-openai');
    expect(detectSiteInitializationPreset('https://' + host + '/anthropic')?.id).toBe('minimax-claude');
    expect(detectSiteInitializationPreset('https://' + host + '.example.test/v1')).toBeNull();
  });

  it.each([
    ['api.deepseek.com', 'deepseek-openai'],
    ['coding.dashscope.aliyuncs.com', 'codingplan-openai'],
    ['api.moonshot.cn', 'moonshot-openai'],
    ['api.moonshot.ai', 'moonshot-intl-openai'],
    ['api-inference.modelscope.cn', 'modelscope-openai'],
    ['api.orcarouter.ai', 'orcarouter-openai'],
    ['infistar.cc', 'infistar-openai'],
    ['api.cheaperinference.com', 'cheaperinference-openai'],
    ['api.nodecode.ai', 'nodecode-openai'],
  ])('保存时去掉 /v1 后仍识别 %s 的预设', (host, id) => {
    expect(detectSiteInitializationPreset('https://' + host, getSiteInitializationPreset(id)?.platform)?.id).toBe(id);
  });

  it('不会将无关地址或错误来源识别为官方预设', () => {
    expect(detectSiteInitializationPreset('https://api.openai.com/v1')).toBeNull();
    expect(detectSiteInitializationPreset('http://api.moonshot.ai/v1')).toBeNull();
    expect(detectSiteInitializationPreset('https://api.moonshot.ai.example.test/anthropic')).toBeNull();
    expect(detectSiteInitializationPreset('https://user@api.moonshot.cn/v1', 'openai')).toBeNull();
    expect(detectSiteInitializationPreset('https://api.deepseek.com/v1/chat/completions', 'openai')?.id).toBe('deepseek-openai');
  });
});
