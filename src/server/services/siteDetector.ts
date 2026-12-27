import { normalizeOpenRouterUrl } from '../../shared/platformIdentity.js';
import { detectPlatform } from './platforms/index.js';
import { detectSiteInitializationPreset } from '../../shared/siteInitializationPresets.js';
import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';

export async function detectSite(url: string) {
  const analyzed = analyzePrimarySiteUrl(url);
  const detectionUrl = analyzed.canonicalUrl;
  const persistedUrl = analyzed.persistedUrl || detectionUrl;
  const preset = detectSiteInitializationPreset(detectionUrl);
  if (preset) {
    return {
      url: preset.platform === 'openrouter' ? normalizeOpenRouterUrl(persistedUrl) : persistedUrl,
      platform: preset.platform,
      initializationPresetId: preset.id,
    };
  }
  // 带着 /v1 之类的接口路径识别不出时，用去掉路径后的地址再试一次。
  const detected = await detectPlatform(detectionUrl)
    ?? (persistedUrl === detectionUrl ? null : await detectPlatform(persistedUrl));
  if (!detected) return null;
  const { adapter, primaryUrl } = detected;
  return {
    url: primaryUrl ?? persistedUrl,
    platform: adapter.platformName,
    ...(adapter.supportsCheckinPresets ? { supportsCheckinPresets: true } : {}),
  };
}
