import './test-fixtures/isolatedDb.js';
import { withConfig } from './test-fixtures/withConfig.js';
import { beforeEach, describe, expect, it } from 'vitest';

import { config } from './config.js';
import { prepareImportedRuntimeSettings, prepareRuntimeSettings } from './services/runtimeSettingRegistry.js';
import { applyRuntimeSettings } from './runtimeSettingsHydration.js';

beforeEach(() => withConfig(structuredClone(config)));

describe('applyRuntimeSettings', () => {
  it('retains the stored notification target while limiting new settings and imports', () => {
    const value = 'https://example.org/' + 'a'.repeat(8192);
    applyRuntimeSettings(new Map([['telegram_api_base_url', JSON.stringify(value)]]));
    expect(config.telegramApiBaseUrl).toBe(value);
    expect(() => prepareRuntimeSettings({ telegramApiBaseUrl: value })).toThrow('8192');
    expect(() => prepareImportedRuntimeSettings([{ key: 'telegram_api_base_url', value }])).toThrow('8192');
  });

  it('hydrates persisted runtime settings that should survive restarts', () => {
    config.disableCrossProtocolFallback = false;
    config.responsesCompactFallbackToResponsesEnabled = false;
    config.webhookEnabled = true;
    config.barkEnabled = true;
    config.serverChanEnabled = true;
    config.globalAllowedModels = [];

    applyRuntimeSettings(new Map([
      ['disable_cross_protocol_fallback', JSON.stringify(true)],
      ['responses_compact_fallback_to_responses_enabled', JSON.stringify(true)],
      ['webhook_enabled', JSON.stringify(false)],
      ['bark_enabled', JSON.stringify(false)],
      ['serverchan_enabled', JSON.stringify(false)],
      ['global_allowed_models', JSON.stringify(['gpt-5.4', ' claude-3.7-sonnet '])],
    ]));

    expect(config.disableCrossProtocolFallback).toBe(true);
    expect(config.responsesCompactFallbackToResponsesEnabled).toBe(true);
    expect(config.webhookEnabled).toBe(false);
    expect(config.barkEnabled).toBe(false);
    expect(config.serverChanEnabled).toBe(false);
    expect(config.globalAllowedModels).toEqual(['gpt-5.4', 'claude-3.7-sonnet']);
  });

  it('normalizes smtpPort to a positive integer during hydration', () => {
    config.smtpPort = 587;

    applyRuntimeSettings(new Map([
      ['smtp_port', JSON.stringify(587.9)],
    ]));

    expect(config.smtpPort).toBe(587);
  });

  it('keeps 1.4 stored proxy credentials, retention and header aliases through startup', () => {
    config.proxyToken = 'environment-default';
    config.codexHeaderDefaults = { userAgent: 'default-agent', betaFeatures: 'stable' };
    applyRuntimeSettings(new Map([
      ['proxy_token', JSON.stringify('old-deployment-token')],
      ['log_cleanup_retention_days', '4000'],
      ['codex_header_defaults', JSON.stringify({ userAgent: 123, 'user-agent': ' legacy-agent ', betaFeatures: {} })],
    ]));
    expect(config.proxyToken).toBe('old-deployment-token');
    expect(config.logCleanupRetentionDays).toBe(4000);
    expect(config.codexHeaderDefaults).toEqual({ userAgent: 'legacy-agent', betaFeatures: 'stable' });
  });

  it('accepts a legacy proxy token from backup while keeping the current validation for new tokens', () => {
    const [change] = prepareImportedRuntimeSettings([{ key: 'proxy_token', value: 'old-deployment-token' }]);
    change.apply();
    expect(config.proxyToken).toBe('old-deployment-token');
    expect(() => prepareRuntimeSettings({ proxyToken: 'invalid-new-token' })).toThrow();
  });

  it('hydrates legacy double-encoded global model allowlist values', () => {
    config.globalAllowedModels = [];

    applyRuntimeSettings(new Map([
      ['global_allowed_models', JSON.stringify(JSON.stringify(['model-alpha', ' model-beta ', 'model-gamma']))],
    ]));

    expect(config.globalAllowedModels).toEqual(['model-alpha', 'model-beta', 'model-gamma']);
  });
});
