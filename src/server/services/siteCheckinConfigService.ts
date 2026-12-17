import { parseSiteCheckinConfig, resolveCheckinUrl, type SiteCheckinConfig } from '../shared/siteCheckin.js';

export function normalizeSiteCheckinConfig(input: unknown, siteUrl: string): string | null {
  const config = parseSiteCheckinConfig(input);
  if (!config || config.mode === 'native') return null;
  if (config.mode === 'custom') {
    resolveCheckinUrl(siteUrl, config.claimRequest.path, config.timeZone);
    if (config.statusRequest) resolveCheckinUrl(siteUrl, config.statusRequest.path, config.timeZone);
  }
  return JSON.stringify(config);
}

export function presentSiteCheckinConfig(input: unknown): { checkinConfig: SiteCheckinConfig | null; checkinConfigError?: string } {
  try { return { checkinConfig: parseSiteCheckinConfig(input) }; }
  catch { return { checkinConfig: null, checkinConfigError: '已存签到配置无效，请在签到设置中修正' }; }
}
