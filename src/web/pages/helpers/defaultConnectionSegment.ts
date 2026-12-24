export type InitialConnectionSegment = 'session' | 'apikey';

const SESSION_FIRST_PLATFORMS = new Set([
  'new-api',
  'one-api',
  'anyrouter',
  'veloera',
  'one-hub',
  'done-hub',
  'sub2api',
  'codex',
]);

const API_KEY_FIRST_PLATFORMS = new Set([
  'openai',
  'orcarouter',
  'cheaperinference',
  'nodecode',
  'hopscotch',
  'claude',
  'gemini',
  'cliproxyapi',
]);

export function resolveInitialConnectionSegment(platform?: string | null): InitialConnectionSegment {
  const normalized = (platform || '').trim().toLowerCase();
  if (SESSION_FIRST_PLATFORMS.has(normalized)) return 'session';
  if (API_KEY_FIRST_PLATFORMS.has(normalized)) return 'apikey';
  return 'apikey';
}
