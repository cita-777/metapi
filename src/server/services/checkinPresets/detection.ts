import { normalizePlatformAlias } from '../../../shared/platformIdentity.js';
import type { CheckinDetection } from '../../../shared/checkinDetection.js';
import { checkinPresets, findCheckinPreset } from './catalogue.js';
import { normalizeSessionToken, parseSiteUrl, requestPreset, type PresetRequestInput } from './transport.js';

/** Probe only catalogue status paths, sequentially and once per distinct path. */
export async function detectCheckinPreset(input: PresetRequestInput & {
  platform: string; accountId: number | null;
}): Promise<CheckinDetection> {
  const metadata = { detectedAt: new Date().toISOString(), accountId: input.accountId };
  const token = normalizeSessionToken(input.accessToken);
  if (!token) return { ...metadata, state: 'needs_login' };
  const siteUrl = parseSiteUrl(input.site.url);
  if (!siteUrl) return { ...metadata, state: 'temporary_failure' };
  const presets = checkinPresets.filter((preset) => preset.platform === normalizePlatformAlias(input.platform));
  const matches = new Set<string>();
  let auth = 0;
  let relevant = 0;
  let blocked = false;
  let temporary = false;
  for (const path of new Set(presets.map((preset) => preset.statusPath))) {
    try {
      const reply = await requestPreset(input, siteUrl, token, 'GET', path);
      if (reply.status === 404 || reply.status === 405 || (!reply.refusal && reply.body === null)) continue;
      relevant++;
      if (reply.refusal === 'blocked') blocked = true;
      else if (reply.refusal === 'temporary_failure') temporary = true;
      else if (reply.refusal === 'auth') auth++;
      else for (const preset of presets.filter((item) => item.statusPath === path)) {
        if (preset.matchStatus(reply)) matches.add(preset.id);
      }
    } catch {
      relevant++;
      temporary = true;
    }
  }
  const candidates = [...matches].sort();
  if (candidates.length === 1) return { ...metadata, state: 'matched', presetId: candidates[0] };
  if (candidates.length > 1) return { ...metadata, state: 'ambiguous', candidates };
  if (blocked) return { ...metadata, state: 'blocked' };
  if (temporary) return { ...metadata, state: 'temporary_failure' };
  if (relevant > 0 && auth === relevant) return { ...metadata, state: 'needs_login' };
  return { ...metadata, state: 'unknown' };
}

/** Canonicalize stored/imported JSON. Unknown fields and obsolete catalogue ids never escape. */
export function parseCheckinDetection(value: unknown, platform: string): CheckinDetection | null {
  if (typeof value === 'string') {
    try { value = JSON.parse(value); } catch { return null; }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const row = value as Record<string, unknown>;
  if (typeof row.detectedAt !== 'string' || !Number.isFinite(Date.parse(row.detectedAt))
    || !(row.accountId === null || (Number.isSafeInteger(row.accountId) && Number(row.accountId) > 0))) return null;
  const metadata = { detectedAt: row.detectedAt, accountId: row.accountId as number | null };
  if (row.state === 'matched' && findCheckinPreset(row.presetId, platform)) {
    return { ...metadata, state: 'matched', presetId: row.presetId as string };
  }
  if (row.state === 'ambiguous' && Array.isArray(row.candidates)
    && row.candidates.every((id) => checkinPresets.some((preset) => preset.id === id && preset.platform === normalizePlatformAlias(platform)))) {
    const candidates = [...new Set(row.candidates as string[])].sort();
    if (candidates.length > 1) return { ...metadata, state: 'ambiguous', candidates };
  }
  if (row.state === 'unknown' || row.state === 'needs_login' || row.state === 'blocked' || row.state === 'temporary_failure') {
    return { ...metadata, state: row.state };
  }
  return null;
}
