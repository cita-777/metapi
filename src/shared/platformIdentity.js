export const PLATFORM_ALIASES = Object.assign(Object.create(null), {
  anyrouter: 'new-api',
  'wong-gongyi': 'new-api',
  'vo-api': 'new-api',
  'super-api': 'new-api',
  'rix-api': 'new-api',
  'neo-api': 'new-api',
  newapi: 'new-api',
  'new api': 'new-api',
  'new-api': 'new-api',
  sub2api: 'sub2api',
  openrouter: 'openrouter',
  orcarouter: 'orcarouter',
  cheaperinference: 'cheaperinference',
  nodecode: 'nodecode',
  trustedrouter: 'trustedrouter',
  openai: 'openai',
  codex: 'codex',
  'chatgpt-codex': 'codex',
  'chatgpt codex': 'codex',
  anthropic: 'claude',
  claude: 'claude',
  gemini: 'gemini',
  antigravity: 'antigravity',
  'anti-gravity': 'antigravity',
  google: 'gemini',
  cliproxyapi: 'cliproxyapi',
  cpa: 'cliproxyapi',
  'cli-proxy-api': 'cliproxyapi',
});

// 旧标识只用于清理与输入校验，不能再解析为可选平台。
const RETIRED_BRAND = /\b(?:one[\s_-]*(?:api|hub)|done[\s_-]*hub|veloera|gemini[\s_-]*cli)\b/i;

export function isRetiredPlatform(value) {
  if (typeof value !== 'string') return false;
  const platform = value.trim();
  return platform === RETIRED_BRAND.exec(platform)?.[0];
}

// 仅供自动识别。标题、站名等自由文本不能用于判断数据归属。
export function hasRetiredPlatformBrand(value) {
  return typeof value === 'string' && RETIRED_BRAND.test(value);
}

function getPlatformAlias(raw) {
  return Object.prototype.hasOwnProperty.call(PLATFORM_ALIASES, raw)
    ? PLATFORM_ALIASES[raw]
    : undefined;
}

function parseUrlCandidate(url) {
  const normalized = typeof url === 'string' ? url.trim() : '';
  if (!normalized) return null;
  try {
    const parsed = new URL(normalized.includes('://') ? normalized : `https://${normalized}`);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password) return null;
    return parsed;
  } catch {
    return null;
  }
}

function hasPathPrefix(path, prefix) {
  return path === prefix || path.startsWith(`${prefix}/`);
}

export function shouldSkipPlatformProbe(url) {
  const host = parseUrlCandidate(url)?.hostname;
  // Google 的内部服务地址由多个产品共用，不能据此推断授权提供方。
  return host === 'cloudcode-pa.googleapis.com' || !!host?.split('.').some(isRetiredPlatform);
}

export function normalizePlatformAlias(platform) {
  const raw = typeof platform === 'string' ? platform.trim().toLowerCase() : '';
  if (!raw) return '';
  return getPlatformAlias(raw) ?? raw;
}

export const OPENROUTER_URL = 'https://openrouter.ai/api/v1';

/** 只给显式选择或识别出的 OpenRouter 使用，不改变旧的 OpenAI 兼容站点。 */
export function normalizeOpenRouterUrl(url) {
  if (detectPlatformByUrlHint(url) === 'openrouter') return OPENROUTER_URL;
  return url;
}

export function detectPlatformByUrlHint(url, { allowRemoteCliProxyPort = false } = {}) {
  const parsed = parseUrlCandidate(url);
  if (!parsed) return undefined;
  const { hostname: host, port } = parsed;
  const path = parsed.pathname.toLowerCase();

  if (host === 'openrouter.ai') return 'openrouter';
  if (host === 'api.openai.com') return 'openai';
  if (host === 'chatgpt.com' && hasPathPrefix(path, '/backend-api/codex')) return 'codex';
  if (host === 'api.anthropic.com' || (host === 'anthropic.com' && hasPathPrefix(path, '/v1'))) return 'claude';
  if (
    host === 'generativelanguage.googleapis.com'
    || host === 'gemini.google.com'
    || ((host === 'googleapis.com' || host.endsWith('.googleapis.com')) && hasPathPrefix(path, '/v1beta/openai'))
  ) {
    return 'gemini';
  }
  // OrcaRouter is an upstream API host, not a free-form URL marker. Keep the
  // match bounded to the official host (and its explicitly delegated
  // subdomains) so a token is never routed to an unrelated URL containing the
  // provider name in a path, query, or userinfo component.
  if (host === 'api.orcarouter.ai' || host.endsWith('.orcarouter.ai')) return 'orcarouter';
  if (host === 'api.cheaperinference.com' || host.endsWith('.cheaperinference.com')) return 'cheaperinference';
  if (host === 'api.nodecode.ai' || host.endsWith('.nodecode.ai')) return 'nodecode';
  if (host === 'api.trustedrouter.com' || host.endsWith('.trustedrouter.com')) return 'trustedrouter';

  if (host.includes('anyrouter')) return 'new-api';
  if (host.includes('sub2api')) return 'sub2api';
  if (host.includes('cliproxy')) return 'cliproxyapi';
  if (host.includes('antigravity')) return 'antigravity';
  if (port === '8317' && (allowRemoteCliProxyPort || ['localhost', '127.0.0.1', '[::1]'].includes(host))) {
    return 'cliproxyapi';
  }

  return undefined;
}
