import { getSiteConnectionModes } from '../../../shared/siteConnectionModes.js';

export type InitialConnectionSegment = 'session' | 'apikey';

export function resolveInitialConnectionSegment(platform?: string | null): InitialConnectionSegment {
  const modes = getSiteConnectionModes(platform ?? '', false);
  return modes.includes('session') ? 'session' : 'apikey';
}
