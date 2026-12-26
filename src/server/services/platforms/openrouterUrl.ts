import { isIP } from 'node:net';
import { normalizeOpenRouterUrl, normalizePlatformAlias } from '../../../shared/platformIdentity.js';

export class OpenRouterUrlError extends Error {
  constructor() {
    super('OpenRouter 地址必须使用 HTTPS');
  }
}

export function isOpenRouterPlatform(platform: string): boolean {
  return normalizePlatformAlias(platform) === 'openrouter';
}

/** 选择端点时跳过历史配置中的不合规地址，避免阻塞同站点的其他端点。 */
export function tryResolveOpenRouterApiUrl(platform: string, raw: string): string | null {
  if (!isOpenRouterPlatform(platform)) return raw;
  const normalized = normalizeOpenRouterUrl(raw);
  const url = URL.canParse(raw) ? new URL(raw) : URL.canParse(normalized) ? new URL(normalized) : null;
  if (url?.protocol === 'https:') return normalized;
  if (url?.protocol === 'http:') {
    const host = url.hostname;
    if (host === 'localhost' || host === '[::1]' || (isIP(host) === 4 && host.startsWith('127.'))) return normalized;
  }
  return null;
}

/** 站点保存、适配器和转发请求使用同一地址规则。 */
export function resolveOpenRouterApiUrl(platform: string, raw: string): string {
  const resolved = tryResolveOpenRouterApiUrl(platform, raw);
  if (resolved === null) throw new OpenRouterUrlError();
  return resolved;
}
