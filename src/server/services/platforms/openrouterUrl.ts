import { isIP } from 'node:net';
import { normalizeOpenRouterUrl, normalizePlatformAlias } from '../../../shared/platformIdentity.js';

/** 在适配器附加凭据、代理选择主地址或备用地址时执行同一检查。 */
export function resolveOpenRouterApiUrl(platform: string, raw: string): string {
  if (normalizePlatformAlias(platform) !== 'openrouter') return raw;
  const normalized = normalizeOpenRouterUrl(raw);
  const url = URL.canParse(raw) ? new URL(raw) : URL.canParse(normalized) ? new URL(normalized) : null;
  if (url?.protocol === 'https:') return normalized;
  if (url?.protocol === 'http:') {
    const host = url.hostname;
    if (host === 'localhost' || host === '[::1]' || (isIP(host) === 4 && host.startsWith('127.'))) return normalized;
  }
  throw new Error('OpenRouter 地址必须使用 HTTPS');
}
