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
    expect(detectPlatformByUrlHint('https://evil.example.com/?next=https://api.openai.com/v1/models')).toBeUndefined();
  });
});
