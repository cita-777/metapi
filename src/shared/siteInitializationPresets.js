import { OFFICIAL_BALANCE_PROVIDERS, resolveOfficialBalanceProvider } from './officialBalance.js';
import { OPENROUTER_URL, detectPlatformByUrlHint } from './platformIdentity.js';
import { analyzePrimarySiteUrl } from './sitePrimaryUrl.js';

function normalizeUrlCandidate(url) {
  return typeof url === 'string' ? url.trim() : '';
}

function parseUrlCandidate(url) {
  const normalized = normalizeUrlCandidate(url);
  if (!normalized) return null;

  const candidates = normalized.includes('://')
    ? [normalized]
    : [`https://${normalized}`];

  for (const candidate of candidates) {
    try {
      return new URL(candidate);
    } catch {}
  }
  return null;
}

function normalizePathname(pathname) {
  let normalized = typeof pathname === 'string' ? pathname.trim() : '';
  if (!normalized.startsWith('/')) normalized = `/${normalized}`;
  while (normalized.length > 1 && normalized.endsWith('/')) {
    normalized = normalized.slice(0, -1);
  }
  return normalized;
}

function matchesHostAndPaths(url, hostname, paths) {
  const parsed = parseUrlCandidate(url);
  if (!parsed) return false;
  return parsed.hostname === hostname && paths.includes(normalizePathname(parsed.pathname));
}

function officialEndpoint(provider, platform) {
  const path = platform === 'openai' ? '/v1' : '/anthropic';
  return {
    platform,
    defaultUrl: provider.origin + path,
    initialSegment: 'apikey',
    matches(url) {
      const parsed = parseUrlCandidate(url);
      if (!parsed || resolveOfficialBalanceProvider(platform, parsed.href) !== provider) return false;
      const pathname = normalizePathname(parsed.pathname);
      return pathname === path || (platform === 'openai' && pathname === '/');
    },
  };
}

// 只在新建连接时改为读取目录。换 Key 时保留原先跳过验证的默认值。
const FETCH_MODELS_ON_CREATE = Object.freeze({
  recommendedSkipModelFetch: false,
  skipModelValidationOnKeyChange: true,
});

const CODINGPLAN_RECOMMENDED_MODELS = Object.freeze([
  'qwen3.7-plus',
  'qwen3.6-plus',
  'qwen3.5-plus',
  'glm-5',
]);

const ZHIPU_CODING_PLAN_RECOMMENDED_MODELS = Object.freeze([
  'glm-5.4',
  'glm-5.3',
  'glm-5.3-flash',
]);

const DEEPSEEK_RECOMMENDED_MODELS = Object.freeze([
  'deepseek-flash',
  'deepseek-v4-pro',
]);

const MOONSHOT_RECOMMENDED_MODELS = Object.freeze([
  'kimi-k3.1-pro',
  'kimi-k3',
]);

const MINIMAX_RECOMMENDED_MODELS = Object.freeze([
  'MiniMax-M4',
  'MiniMax-M3.1-Flash',
]);

const MODELSCOPE_RECOMMENDED_MODELS = Object.freeze([
  'Qwen/Qwen3.5-397B-A17B',
  'deepseek-ai/DeepSeek-V4-Pro',
]);

const DOUBAO_CODING_RECOMMENDED_MODELS = Object.freeze([
  'ark-code-latest',
  'doubao-seed-2.1-pro',
  'doubao-seed-2.1-lite',
]);

const ORCAROUTER_RECOMMENDED_MODELS = Object.freeze([
  'orcarouter/auto',
]);

const INFISTAR_RECOMMENDED_MODELS = Object.freeze([
  'qwen-plus',
]);

const CHEAPERINFERENCE_RECOMMENDED_MODELS = Object.freeze([
  'gpt-5.4-mini',
]);

const NODECODE_RECOMMENDED_MODELS = Object.freeze([
  'nodecode-cyber-v1',
]);

const SITE_INITIALIZATION_PRESETS = Object.freeze([
  Object.freeze({
    id: 'codingplan-openai',
    label: '阿里云 Coding Plan / OpenAI',
    providerLabel: '阿里云 Coding Plan',
    description: '限订阅者本人在支持的编程工具中交互使用，禁止共享或用于脚本和自建后端',
    platform: 'openai',
    defaultUrl: 'https://coding.dashscope.aliyuncs.com/v1',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: true,
    recommendedModels: CODINGPLAN_RECOMMENDED_MODELS,
    docsUrl: 'https://help.aliyun.com/zh/model-studio/coding-plan-faq',
    matches(url) {
      return matchesHostAndPaths(url, 'coding.dashscope.aliyuncs.com', ['/v1']);
    },
  }),
  Object.freeze({
    id: 'codingplan-claude',
    label: '阿里云 Coding Plan / Claude',
    providerLabel: '阿里云 Coding Plan',
    description: '限订阅者本人在支持的编程工具中交互使用，禁止共享或用于脚本和自建后端',
    platform: 'claude',
    defaultUrl: 'https://coding.dashscope.aliyuncs.com/apps/anthropic',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: true,
    recommendedModels: CODINGPLAN_RECOMMENDED_MODELS,
    docsUrl: 'https://help.aliyun.com/zh/model-studio/coding-plan-faq',
    matches(url) {
      return matchesHostAndPaths(url, 'coding.dashscope.aliyuncs.com', ['/apps/anthropic']);
    },
  }),
  Object.freeze({
    id: 'zhipu-coding-plan-openai',
    label: '智谱 Coding Plan / OpenAI',
    providerLabel: '智谱 Coding Plan',
    description: '限订阅者本人在指定编程工具中使用，禁止共享。个人版、团队版和标准 API 的 Key 不通用',
    platform: 'openai',
    defaultUrl: 'https://open.bigmodel.cn/api/coding/paas/v4',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: true,
    recommendedModels: ZHIPU_CODING_PLAN_RECOMMENDED_MODELS,
    docsUrl: 'https://docs.bigmodel.cn/cn/coding-plan/faq',
    matches(url) {
      return matchesHostAndPaths(url, 'open.bigmodel.cn', ['/api/coding/paas/v4']);
    },
  }),
  Object.freeze({
    id: 'zhipu-coding-plan-claude',
    label: '智谱 Coding Plan / Claude',
    providerLabel: '智谱 Coding Plan',
    description: '限订阅者本人在指定编程工具中使用，禁止共享。个人版、团队版和标准 API 的 Key 不通用',
    platform: 'claude',
    defaultUrl: 'https://open.bigmodel.cn/api/anthropic',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: true,
    recommendedModels: ZHIPU_CODING_PLAN_RECOMMENDED_MODELS,
    docsUrl: 'https://docs.bigmodel.cn/cn/coding-plan/faq',
    matches() {
      return false;
    },
  }),
  Object.freeze({
    id: 'deepseek-openai',
    label: 'DeepSeek / OpenAI',
    providerLabel: 'DeepSeek',
    description: '使用 DeepSeek API Key，按需调整预填的模型。人民币余额会折算成美元显示',
    ...officialEndpoint(OFFICIAL_BALANCE_PROVIDERS.deepseek, 'openai'),
    recommendedSkipModelFetch: true,
    recommendedModels: DEEPSEEK_RECOMMENDED_MODELS,
    docsUrl: 'https://api-docs.deepseek.com/',
  }),
  Object.freeze({
    id: 'deepseek-claude',
    label: 'DeepSeek / Claude',
    providerLabel: 'DeepSeek',
    description: '使用 DeepSeek API Key，按需调整预填的模型。人民币余额会折算成美元显示',
    ...officialEndpoint(OFFICIAL_BALANCE_PROVIDERS.deepseek, 'claude'),
    recommendedSkipModelFetch: true,
    recommendedModels: DEEPSEEK_RECOMMENDED_MODELS,
    docsUrl: 'https://api-docs.deepseek.com/guides/anthropic_api/',
  }),
  Object.freeze({
    id: 'moonshot-openai',
    label: 'Kimi 国内站 / OpenAI',
    providerLabel: 'Kimi 国内站',
    description: '使用 Kimi 国内站 API Key，人民币余额会折算成美元显示',
    ...officialEndpoint(OFFICIAL_BALANCE_PROVIDERS.moonshot, 'openai'),
    ...FETCH_MODELS_ON_CREATE,
    recommendedModels: MOONSHOT_RECOMMENDED_MODELS,
    docsUrl: 'https://platform.kimi.com/docs/api/overview',
  }),
  Object.freeze({
    id: 'moonshot-claude',
    label: 'Kimi 国内站 / Claude',
    providerLabel: 'Kimi 国内站',
    description: '使用 Kimi 国内站 API Key，人民币余额会折算成美元显示',
    ...officialEndpoint(OFFICIAL_BALANCE_PROVIDERS.moonshot, 'claude'),
    recommendedSkipModelFetch: true,
    recommendedModels: MOONSHOT_RECOMMENDED_MODELS,
    docsUrl: 'https://platform.kimi.com/docs/guide/claude-code-kimi',
  }),
  Object.freeze({
    id: 'moonshot-intl-openai',
    label: 'Kimi 国际站 / OpenAI',
    providerLabel: 'Kimi 国际站',
    description: '使用 Kimi 国际站 API Key，余额以美元计',
    ...officialEndpoint(OFFICIAL_BALANCE_PROVIDERS.moonshotIntl, 'openai'),
    ...FETCH_MODELS_ON_CREATE,
    recommendedModels: MOONSHOT_RECOMMENDED_MODELS,
    docsUrl: 'https://platform.kimi.ai/docs/get-your-api-key',
  }),
  Object.freeze({
    id: 'moonshot-intl-claude',
    label: 'Kimi 国际站 / Claude',
    providerLabel: 'Kimi 国际站',
    description: '使用 Kimi 国际站 API Key，余额以美元计',
    ...officialEndpoint(OFFICIAL_BALANCE_PROVIDERS.moonshotIntl, 'claude'),
    recommendedSkipModelFetch: true,
    recommendedModels: MOONSHOT_RECOMMENDED_MODELS,
    docsUrl: 'https://platform.kimi.ai/docs/guide/claude-code-kimi',
  }),
  Object.freeze({
    id: 'minimax-openai',
    label: 'MiniMax / OpenAI',
    providerLabel: 'MiniMax',
    description: '使用 MiniMax 国内站 API Key，默认读取模型列表',
    platform: 'openai',
    defaultUrl: 'https://api.minimax.cn/v1',
    initialSegment: 'apikey',
    ...FETCH_MODELS_ON_CREATE,
    recommendedModels: MINIMAX_RECOMMENDED_MODELS,
    docsUrl: 'https://platform.minimax.cn/docs/api-reference/api-overview',
    matches(url) {
      return matchesHostAndPaths(url, 'api.minimax.cn', ['/', '/v1']);
    },
  }),
  Object.freeze({
    id: 'minimax-claude',
    label: 'MiniMax / Claude',
    providerLabel: 'MiniMax',
    description: '使用 MiniMax 国内站 API Key，默认读取模型列表',
    platform: 'claude',
    defaultUrl: 'https://api.minimax.cn/anthropic',
    initialSegment: 'apikey',
    ...FETCH_MODELS_ON_CREATE,
    recommendedModels: MINIMAX_RECOMMENDED_MODELS,
    docsUrl: 'https://platform.minimax.cn/docs/api-reference/text-anthropic-api',
    matches(url) {
      return matchesHostAndPaths(url, 'api.minimax.cn', ['/anthropic']);
    },
  }),
  Object.freeze({
    id: 'modelscope-openai',
    label: 'ModelScope / OpenAI',
    providerLabel: 'ModelScope',
    description: '从魔搭 API-Inference 读取当前 Key 的模型列表',
    platform: 'openai',
    defaultUrl: 'https://api-inference.modelscope.cn/v1',
    initialSegment: 'apikey',
    ...FETCH_MODELS_ON_CREATE,
    recommendedModels: MODELSCOPE_RECOMMENDED_MODELS,
    docsUrl: 'https://www.modelscope.cn/docs/model-service/API-Inference/intro',
    matches(url) {
      return matchesHostAndPaths(url, 'api-inference.modelscope.cn', ['/v1']);
    },
  }),
  Object.freeze({
    id: 'modelscope-claude',
    label: 'ModelScope / Claude',
    providerLabel: 'ModelScope',
    description: '请确认魔搭 API-Inference 中所选模型支持 Claude 兼容接口',
    platform: 'claude',
    defaultUrl: 'https://api-inference.modelscope.cn',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: true,
    recommendedModels: MODELSCOPE_RECOMMENDED_MODELS,
    docsUrl: 'https://www.modelscope.cn/docs/model-service/API-Inference/intro',
    matches(url) {
      return matchesHostAndPaths(url, 'api-inference.modelscope.cn', ['/']);
    },
  }),
  Object.freeze({
    id: 'doubao-coding-openai',
    label: '豆包 Coding Plan / OpenAI',
    providerLabel: '豆包 Coding Plan',
    description: '个人版限本人在方舟支持的编程工具中交互使用。使用 ark-code-latest 时可在方舟控制台选模型',
    platform: 'openai',
    defaultUrl: 'https://ark.cn-beijing.volces.com/api/coding/v3',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: true,
    recommendedModels: DOUBAO_CODING_RECOMMENDED_MODELS,
    docsUrl: 'https://docs.volcengine.com/docs/ark/coding-plan-personal-ai-other-tools?lang=zh',
    matches(url) {
      return matchesHostAndPaths(url, 'ark.cn-beijing.volces.com', ['/api/coding/v3']);
    },
  }),
  Object.freeze({
    id: 'openrouter',
    label: 'OpenRouter',
    providerLabel: 'OpenRouter',
    description: '使用 API Key 转发，或用管理 Key 创建专用模型 Key。',
    platform: 'openrouter',
    defaultUrl: OPENROUTER_URL,
    initialSegment: 'apikey',
    recommendedSkipModelFetch: false,
    recommendedModels: [],
    docsUrl: 'https://openrouter.ai/settings/keys',
    matches(url) {
      return detectPlatformByUrlHint(url) === 'openrouter';
    },
  }),
  Object.freeze({
    id: 'orcarouter-openai',
    label: 'OrcaRouter / OpenAI',
    providerLabel: 'OrcaRouter',
    description: 'OrcaRouter 会为使用 orcarouter/auto 的请求自动选择模型',
    platform: 'orcarouter',
    defaultUrl: 'https://api.orcarouter.ai/v1',
    initialSegment: 'apikey',
    ...FETCH_MODELS_ON_CREATE,
    recommendedModels: ORCAROUTER_RECOMMENDED_MODELS,
    docsUrl: 'https://docs.orcarouter.ai/integrations/overview',
    matches(url) {
      return matchesHostAndPaths(url, 'api.orcarouter.ai', ['/', '/v1']);
    },
  }),
  Object.freeze({
    id: 'infistar-openai',
    label: '无限星河',
    providerLabel: '无限星河',
    description: '可用模型取决于当前 API Key 所在的分组',
    platform: 'openai',
    defaultUrl: 'https://infistar.cc/v1',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: false,
    recommendedModels: INFISTAR_RECOMMENDED_MODELS,
    docsUrl: 'https://doc.infistar.cc/api-overview',
    matches(url) {
      return matchesHostAndPaths(url, 'infistar.cc', ['/', '/v1']);
    },
  }),
  Object.freeze({
    id: 'cheaperinference-openai',
    label: 'Cheaper Inference / OpenAI',
    providerLabel: 'Cheaper Inference',
    description: '使用 Cheaper Inference 的推理 Key 读取模型列表',
    platform: 'cheaperinference',
    defaultUrl: 'https://api.cheaperinference.com/v1',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: false,
    recommendedModels: CHEAPERINFERENCE_RECOMMENDED_MODELS,
    docsUrl: 'https://www.cheaperinference.com/docs',
    matches(url) {
      return matchesHostAndPaths(url, 'api.cheaperinference.com', ['/', '/v1']);
    },
  }),
  Object.freeze({
    id: 'nodecode-openai',
    label: 'Nodecode / OpenAI',
    providerLabel: 'Nodecode',
    description: '使用 Nodecode API Key 读取模型列表',
    platform: 'nodecode',
    defaultUrl: 'https://api.nodecode.ai/v1',
    initialSegment: 'apikey',
    recommendedSkipModelFetch: false,
    recommendedModels: NODECODE_RECOMMENDED_MODELS,
    docsUrl: 'https://nodecode.ai/docs/cyber-litellm',
    matches(url) {
      return matchesHostAndPaths(url, 'api.nodecode.ai', ['/', '/v1']);
    },
  }),
]);

function clonePreset(preset) {
  if (!preset) return null;
  return {
    ...preset,
    recommendedModels: [...preset.recommendedModels],
  };
}

export function listSiteInitializationPresets() {
  return SITE_INITIALIZATION_PRESETS.map((preset) => clonePreset(preset));
}

export function getSiteInitializationPreset(id) {
  const normalizedId = typeof id === 'string' ? id.trim() : '';
  if (!normalizedId) return null;
  return clonePreset(SITE_INITIALIZATION_PRESETS.find((preset) => preset.id === normalizedId) || null);
}

export function detectSiteInitializationPreset(url, platform) {
  // 只在匹配预设时把旧域名当作别名，保存站点和发请求仍用用户的地址。
  const parsed = parseUrlCandidate(url);
  if (parsed?.hostname === 'api.minimaxi.com') {
    parsed.hostname = 'api.minimax.cn';
    url = parsed.href;
  }
  const normalizedPlatform = typeof platform === 'string' ? platform.trim().toLowerCase() : '';
  for (const preset of SITE_INITIALIZATION_PRESETS) {
    if (normalizedPlatform && preset.platform !== normalizedPlatform) continue;
    if (preset.matches(url)) return clonePreset(preset);
  }

  if (!normalizedPlatform) return null;

  const analyzed = analyzePrimarySiteUrl(url);
  // 主地址归一化会去掉用户名和密码，官方预设回退匹配仍须校验原始来源。
  if (resolveOfficialBalanceProvider(normalizedPlatform, analyzed.persistedUrl)
    && !resolveOfficialBalanceProvider(normalizedPlatform, parsed?.href)) return null;
  for (const preset of SITE_INITIALIZATION_PRESETS) {
    if (preset.platform !== normalizedPlatform) continue;
    if (!preset.defaultUrl) continue;
    const presetAnalyzed = analyzePrimarySiteUrl(preset.defaultUrl);
    if (!presetAnalyzed.persistedUrl) continue;
    if (presetAnalyzed.persistedUrl === analyzed.persistedUrl) return clonePreset(preset);
  }

  return null;
}
