import type { ManagementSite } from '../../shared/managementResources.js';
import { getSiteConnectionModes } from '../../shared/siteConnectionModes.js';
import { detectPlatformByUrlHint } from '../../shared/platformIdentity.js';

export type SiteTarget = Partial<Pick<ManagementSite, 'platform' | 'url' | 'oauthProvider' | 'connectionModes'>>;
export type OrdinaryMode = NonNullable<ManagementSite['connectionModes']>[number];

/** 服务端按注册的提供方和站点地址匹配，旧响应仅复用已有的识别规则。 */
export function siteProvider(site: SiteTarget): string | null {
  if (site.oauthProvider !== undefined) return site.oauthProvider;
  if (site.platform === 'antigravity') return 'antigravity';
  if ((site.platform === 'codex' || site.platform === 'claude') && detectPlatformByUrlHint(site.url ?? '') === site.platform)
    return site.platform;
  return null;
}

export function connectionModes(site: SiteTarget): readonly OrdinaryMode[] {
  return site.connectionModes ?? getSiteConnectionModes(site.platform ?? '', Boolean(siteProvider(site)));
}

export function requiresOAuth(site: SiteTarget): boolean {
  return connectionModes(site).length === 0;
}

/** 内置站点的默认名称只在普通连接视图里简写，编辑保存仍用原值。 */
export function ordinarySiteName(site: SiteTarget & { name: string }): string {
  return siteProvider(site) === 'claude' && site.name === 'Anthropic Claude OAuth'
    ? 'Anthropic Claude'
    : site.name;
}
