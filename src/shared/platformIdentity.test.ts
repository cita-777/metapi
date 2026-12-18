import { describe, expect, it } from 'vitest';

import {
  detectPlatformByUrlHint,
  normalizePlatformAlias,
} from './platformIdentity.js';

describe('platformIdentity', () => {
  it('normalizes shared platform aliases', () => {
    expect(normalizePlatformAlias('chatgpt-codex')).toBe('codex');
    expect(normalizePlatformAlias('anti-gravity')).toBe('antigravity');
    expect(normalizePlatformAlias('one api')).toBe('one-api');
    expect(normalizePlatformAlias('orcarouter')).toBe('orcarouter');
    expect(normalizePlatformAlias('cheaperinference')).toBe('cheaperinference');
    expect(normalizePlatformAlias('nodecode')).toBe('nodecode');
    expect(normalizePlatformAlias('hopscotch')).toBe('hopscotch');
    expect(normalizePlatformAlias('')).toBe('');
  });

  it('detects platform by well-known url hints', () => {
    expect(detectPlatformByUrlHint('https://api.openai.com/v1/models')).toBe('openai');
    expect(detectPlatformByUrlHint('https://chatgpt.com/backend-api/codex')).toBe('codex');
    expect(detectPlatformByUrlHint('https://api.anthropic.com/v1/messages')).toBe('claude');
    expect(detectPlatformByUrlHint('https://generativelanguage.googleapis.com/v1beta')).toBe('gemini');
    expect(detectPlatformByUrlHint('https://cloudcode-pa.googleapis.com')).toBe('gemini-cli');
    expect(detectPlatformByUrlHint('http://127.0.0.1:8317/v1/models')).toBe('cliproxyapi');
    expect(detectPlatformByUrlHint('https://api.orcarouter.ai/v1/models')).toBe('orcarouter');
    expect(detectPlatformByUrlHint('https://gateway.orcarouter.ai/v1/models')).toBe('orcarouter');
    expect(detectPlatformByUrlHint('https://evil.example.com/orcarouter/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://evil.example.com/?next=https://api.orcarouter.ai/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://api.cheaperinference.com/v1/models')).toBe('cheaperinference');
    expect(detectPlatformByUrlHint('https://evil.example.com/cheaperinference/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://api.nodecode.ai/v1/models')).toBe('nodecode');
    expect(detectPlatformByUrlHint('https://eu.nodecode.ai/v1/models')).toBe('nodecode');
    expect(detectPlatformByUrlHint('https://evil.example.com/nodecode/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://evil.example.com/?next=https://api.nodecode.ai/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://api.hopscotchlabs.ai/v1/models')).toBe('hopscotch');
    expect(detectPlatformByUrlHint('https://evil.example.com/hopscotch/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://evil.example.com/?next=https://api.hopscotchlabs.ai/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://api.hopscotchlabs.ai.evil.example/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://evil.example.com/?next=https://api.openai.com/v1/models')).toBeUndefined();
  });

  it.each([
    ['api.openai.com/v1', 'openai'],
    ['https://API.OPENAI.COM:443/v1', 'openai'],
    ['https://chatgpt.com/backend-api/codex/responses', 'codex'],
    ['https://anthropic.com/v1/messages', 'claude'],
    ['https://gemini.google.com', 'gemini'],
    ['https://googleapis.com/v1beta/openai/models', 'gemini'],
    ['https://service.googleapis.com/v1beta/openai/models', 'gemini'],
    ['https://cloudcode-pa.googleapis.com/v1internal', 'gemini-cli'],
    ['http://localhost:8317/v1', 'cliproxyapi'],
    ['http://[::1]:8317/v1', 'cliproxyapi'],
    ['https://api.orcarouter.ai:8317/v1', 'orcarouter'],
    ['https://api.cheaperinference.com:8317/v1', 'cheaperinference'],
    ['https://cliproxy.example.com/v1', 'cliproxyapi'],
    ['https://antigravity.example.com', 'antigravity'],
  ])('preserves supported official URL %s', (url, platform) => {
    expect(detectPlatformByUrlHint(url)).toBe(platform);
  });

  it.each([
    'https://example.invalid/api.openai.com',
    'https://example.invalid/?next=https://api.anthropic.com/v1',
    'https://example.invalid/#generativelanguage.googleapis.com',
    'https://cloudcode-pa.googleapis.com@example.invalid',
    'https://api.openai.com.example.invalid',
    'https://evil-api.anthropic.com',
    'https://gemini.google.com.example.invalid',
    'https://cloudcode-pa.googleapis.com.example.invalid',
    'https://example.invalid/chatgpt.com/backend-api/codex',
    'https://chatgpt.com/backend-api/codex-evil',
    'https://anthropic.com/v10',
    'https://service.googleapis.com/v1beta/openai-evil',
    'https://service.googleapis.com.example.invalid/v1beta/openai',
    'https://user:password@api.openai.com',
    'ftp://api.openai.com/v1',
    'file://api.anthropic.com/v1',
    'javascript://gemini.google.com',
    'https://example.invalid/?next=cliproxy',
    'https://gateway.example.com:8317/v1',
    'https://example.invalid/?next=example.invalid:8317/',
    'https://example.invalid/#antigravity',
    'not a URL',
  ])('does not infer an official provider from unrelated URL components: %s', (url) => {
    expect(detectPlatformByUrlHint(url)).toBeUndefined();
  });

  it.each([
    'https://gateway.invalid/user:8317/',
    'https://gateway.invalid/?next=example.invalid:8317/',
    'https://cliproxy@gateway.invalid:8317/v1',
  ])('ignores unrelated or credentialed markers in the remote port fallback: %s', (url) => {
    expect(detectPlatformByUrlHint(url, { allowRemoteCliProxyPort: true })).toBeUndefined();
  });
});
