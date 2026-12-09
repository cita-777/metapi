import { config } from './config.js';
import { isRecord } from './shared/values.js';
import { hydrateRegisteredRuntimeSettings } from './services/runtimeSettingRegistry.js';

export function parseSettingFromMap<T>(settingsMap: Map<string, string>, key: string): T | undefined {
  const raw = settingsMap.get(key);
  if (typeof raw !== 'string' || !raw) return undefined;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return undefined;
  }
}

export function applyRuntimeSettings(settingsMap: Map<string, string>) {
  hydrateRegisteredRuntimeSettings(settingsMap);
  const authToken = parseSettingFromMap<string>(settingsMap, 'auth_token');
  if (typeof authToken === 'string' && authToken) config.authToken = authToken;
  const defaults = parseSettingFromMap<unknown>(settingsMap, 'codex_header_defaults');
  if (isRecord(defaults)) {
    const userAgent = typeof defaults.userAgent === 'string' ? defaults.userAgent : defaults['user-agent'];
    const betaFeatures = typeof defaults.betaFeatures === 'string' ? defaults.betaFeatures : defaults['beta-features'];
    config.codexHeaderDefaults = {
      userAgent: typeof userAgent === 'string' ? userAgent.trim() : config.codexHeaderDefaults.userAgent,
      betaFeatures: typeof betaFeatures === 'string' ? betaFeatures.trim() : config.codexHeaderDefaults.betaFeatures,
    };
  }
}
