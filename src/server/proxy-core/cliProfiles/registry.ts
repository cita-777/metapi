import { claudeCodeCliProfile } from './claudeCodeProfile.js';
import { codexCliProfile } from './codexProfile.js';
import { geminiCliProfile } from './geminiCliProfile.js';
import { genericCliProfile } from './genericProfile.js';
import type { CliProfileDefinition, DetectCliProfileInput, DetectedCliProfile } from './types.js';

const orderedProfiles: CliProfileDefinition[] = [
  claudeCodeCliProfile,
  codexCliProfile,
  geminiCliProfile,
];

export function detectCliProfile(input: DetectCliProfileInput): DetectedCliProfile {
  for (const profile of orderedProfiles) {
    const detected = profile.detect(input);
    if (!detected) continue;
    return {
      ...detected,
      capabilities: profile.capabilities,
    };
  }

  return {
    id: genericCliProfile.id,
    capabilities: genericCliProfile.capabilities,
  };
}
