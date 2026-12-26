import { isRetiredPlatform, normalizePlatformAlias } from './platformIdentity.js';

/** 面板可管理账号，标准 API 只接收 Key，订阅账号在 OAuth 管理中添加。 */
export function getSiteConnectionModes(platform, providerSite) {
  if (isRetiredPlatform(platform)) return [];
  switch (normalizePlatformAlias(platform)) {
    case 'new-api':
    case 'anyrouter':
    case 'sub2api':
      return ['apikey', 'session', 'password'];
    case 'codex':
      return providerSite ? [] : ['apikey'];
    case 'antigravity':
      return [];
    default:
      return ['apikey'];
  }
}
