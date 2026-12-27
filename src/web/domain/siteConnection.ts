import type { ManagementSite } from '../../shared/managementResources.js';
import { getSiteConnectionModes, usesManagementKey } from '../../shared/siteConnectionModes.js';
import { detectPlatformByUrlHint, OPENROUTER_URL } from '../../shared/platformIdentity.js';

export const originalContentHint = '仅普通 API Key 且上下游协议相同时保留请求和响应。模型映射后，客户端看到上游模型名。不补结束标记或用量参数，费用可能缺失';

export type SiteTarget = Partial<Pick<ManagementSite, 'platform' | 'url' | 'oauthProvider' | 'connectionModes'>>;
export type OrdinaryMode = NonNullable<ManagementSite['connectionModes']>[number];

/** 预设和平台选择共用。只有表单自动填入的地址可被替换，手填的相同地址也要保留。 */
export function sitePlatformFields(
  current: { platform: string; url: string; urlAutoFilled?: boolean },
  platform: string,
  creating: boolean,
  presetUrl?: string,
) {
  const managed = creating && usesManagementKey(platform);
  const url = presetUrl ?? (managed ? OPENROUTER_URL : '');
  const canFill = !current.url.trim() || current.urlAutoFilled;
  const clearDefault = !platform || usesManagementKey(current.platform);
  return {
    platform,
    ...(canFill && (url || clearDefault) ? { url, urlAutoFilled: !!url } : {}),
    ...(managed ? { externalCheckinUrl: '', checkinPreset: 'auto' } : {}),
  };
}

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

/** 恢复会影响整站，只接受服务端核对过平台和地址的授权站点，不使用旧版 URL 推断。 */
export function disabledOAuthSites(sites: readonly ManagementSite[] | null): ManagementSite[] {
  return (sites ?? []).filter((site) => site.status === 'disabled' && site.oauthProvider);
}

export function oauthSiteRestoreDescription(site: ManagementSite): string {
  return site.accountCount > (site.oauthAccountCount ?? 0)
    ? '普通连接和订阅账号共用这个站点。启用整站不会更改账号开关，已停用的账号需单独启用。'
    : '启用站点不会更改账号开关。已停用的账号需单独启用。';
}

/** 内置站点的默认名称只在普通连接视图里简写，编辑保存仍用原值。 */
export function ordinarySiteName(site: SiteTarget & { name: string }): string {
  return siteProvider(site) === 'claude' && site.name === 'Anthropic Claude OAuth'
    ? 'Anthropic Claude'
    : site.name;
}
