import { isRetiredPlatform, normalizePlatformAlias } from './platformIdentity.js';

export const modelKeyRebuildWarning = '模型 Key 已保存，但路由重建失败。请刷新模型，不要重新创建 Key';

// 管理 Key 占用账号凭据槽，不能代替模型 Key。两代前端与服务端共用此声明。
export function usesManagementKey(platform) {
  return normalizePlatformAlias(platform) === 'openrouter';
}

export function getSiteConnectionModes(platform, providerSite) {
  if (isRetiredPlatform(platform)) return [];
  if (usesManagementKey(platform)) return ['apikey', 'session'];
  switch (normalizePlatformAlias(platform)) {
    case 'new-api':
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
