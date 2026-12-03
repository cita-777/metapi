import { checkinPresets, findCheckinPreset, type CheckinPresetSummary, type CheckinReply, type CheckinStatusMatch } from './catalogue.js';

export type { CheckinPresetSummary, CheckinReply, CheckinRunResult, CheckinStatusMatch } from './catalogue.js';
export { runPresetCheckin, type RunPresetCheckinInput, type PresetExecution } from './engine.js';

/** Describe the available presets without exposing their protocol details. */
export function listCheckinPresets(): CheckinPresetSummary[] {
  return checkinPresets.map(({ id, label, platform, automationMode, rewardKind }) => ({
    id, label, platform, automationMode, rewardKind,
  }));
}

/** Validate a site's saved or submitted setting, optionally against its platform. */
export function isCheckinPresetSetting(value: unknown, platform?: string): value is string {
  if (value === 'auto' || value === 'none') return true;
  return !!findCheckinPreset(value, platform);
}

/** Validate a site edit without silently replacing an incompatible saved preset. */
export function validateCheckinPresetEdit(
  submitted: unknown,
  platform: string,
  previous?: { checkinPreset: string; platform: string },
): 'invalid' | 'incompatible' | null {
  if (submitted === undefined) {
    if (previous && previous.platform !== platform && !isCheckinPresetSetting(previous.checkinPreset, platform)) {
      return 'incompatible';
    }
    return null;
  }
  if (!isCheckinPresetSetting(submitted)) return 'invalid';
  return isCheckinPresetSetting(submitted, platform) ? null : 'incompatible';
}

/** Interpret one status reply only if it matches the selected preset. */
export function matchCheckinStatus(presetId: string, reply: CheckinReply): CheckinStatusMatch | null {
  return findCheckinPreset(presetId)?.matchStatus(reply) ?? null;
}

export { detectCheckinPreset, parseCheckinDetection } from './detection.js';
