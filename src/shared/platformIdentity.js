export const PLATFORM_ALIASES = Object.assign(Object.create(null), {
  anyrouter: 'anyrouter',
  'wong-gongyi': 'new-api',
  'vo-api': 'new-api',
  'super-api': 'new-api',
  'rix-api': 'new-api',
  'neo-api': 'new-api',
  newapi: 'new-api',
  'new api': 'new-api',
  'new-api': 'new-api',
  oneapi: 'one-api',
  'one api': 'one-api',
  'one-api': 'one-api',
  onehub: 'one-hub',
  'one-hub': 'one-hub',
  donehub: 'done-hub',
  'done-hub': 'done-hub',
  veloera: 'veloera',
  sub2api: 'sub2api',
  orcarouter: 'orcarouter',
  cheaperinference: 'cheaperinference',
  nodecode: 'nodecode',
  hopscotch: 'hopscotch',
  openai: 'openai',
  codex: 'codex',
  'chatgpt-codex': 'codex',
  'chatgpt codex': 'codex',
  anthropic: 'claude',
  claude: 'claude',
  gemini: 'gemini',
  'gemini-cli': 'gemini-cli',
  antigravity: 'antigravity',
  'anti-gravity': 'antigravity',
  google: 'gemini',
  cliproxyapi: 'cliproxyapi',
  cpa: 'cliproxyapi',
  'cli-proxy-api': 'cliproxyapi',
});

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

export function normalizePlatformAlias(platform) {
  const raw = typeof platform === 'string' ? platform.trim().toLowerCase() : '';
  if (!raw) return '';
  return getPlatformAlias(raw) ?? raw;
}

export function detectPlatformByUrlHint(url, { allowRemoteCliProxyPort = false } = {}) {
  const parsed = parseUrlCandidate(url);
  if (!parsed) return undefined;
  const { hostname: host, port } = parsed;
  const path = parsed.pathname.toLowerCase();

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
  if (host === 'cloudcode-pa.googleapis.com') return 'gemini-cli';
  // OrcaRouter is an upstream API host, not a free-form URL marker. Keep the
  // match bounded to the official host (and its explicitly delegated
  // subdomains) so a token is never routed to an unrelated URL containing the
  // provider name in a path, query, or userinfo component.
  if (host === 'api.orcarouter.ai' || host.endsWith('.orcarouter.ai')) return 'orcarouter';
  if (host === 'api.cheaperinference.com' || host.endsWith('.cheaperinference.com')) return 'cheaperinference';
  if (host === 'api.nodecode.ai' || host.endsWith('.nodecode.ai')) return 'nodecode';
  if (host === 'api.hopscotchlabs.ai' || host.endsWith('.hopscotchlabs.ai')) return 'hopscotch';

  if (host.includes('anyrouter')) return 'anyrouter';
  if (host.includes('donehub') || host.includes('done-hub')) return 'done-hub';
  if (host.includes('onehub') || host.includes('one-hub')) return 'one-hub';
  if (host.includes('veloera')) return 'veloera';
  if (host.includes('sub2api')) return 'sub2api';
  if (host.includes('cliproxy')) return 'cliproxyapi';
  if (host.includes('antigravity')) return 'antigravity';
  if (port === '8317' && (allowRemoteCliProxyPort || ['localhost', '127.0.0.1', '[::1]'].includes(host))) {
    return 'cliproxyapi';
  }

  return undefined;
}
