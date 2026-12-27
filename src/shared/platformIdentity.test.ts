import { describe, expect, it } from 'vitest';

import {
  detectPlatformByUrlHint,
  hasRetiredPlatformBrand,
  isRetiredPlatform,
  normalizePlatformAlias,
  shouldSkipPlatformProbe,
} from './platformIdentity.js';

describe('platformIdentity', () => {
  it('normalizes shared platform aliases', () => {
    expect(normalizePlatformAlias('chatgpt-codex')).toBe('codex');
    expect(normalizePlatformAlias('anti-gravity')).toBe('antigravity');
    expect(normalizePlatformAlias(' AnyRouter ')).toBe('new-api');
    expect(normalizePlatformAlias('new api')).toBe('new-api');
    expect(normalizePlatformAlias('google')).toBe('gemini');
    expect(normalizePlatformAlias('orcarouter')).toBe('orcarouter');
    expect(normalizePlatformAlias('cheaperinference')).toBe('cheaperinference');
    expect(normalizePlatformAlias('nodecode')).toBe('nodecode');
    expect(normalizePlatformAlias('trustedrouter')).toBe('trustedrouter');
    expect(normalizePlatformAlias('')).toBe('');
  });

  it('detects platform by well-known url hints', () => {
    expect(detectPlatformByUrlHint('https://api.openai.com/v1/models')).toBe('openai');
    expect(detectPlatformByUrlHint('https://chatgpt.com/backend-api/codex')).toBe('codex');
    expect(detectPlatformByUrlHint('https://api.anthropic.com/v1/messages')).toBe('claude');
    expect(detectPlatformByUrlHint('https://generativelanguage.googleapis.com/v1beta')).toBe('gemini');
    expect(detectPlatformByUrlHint('https://cloudcode-pa.googleapis.com')).toBeUndefined();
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
    expect(detectPlatformByUrlHint('https://api.trustedrouter.com/v1/models')).toBe('trustedrouter');
    expect(detectPlatformByUrlHint('https://api-aws.trustedrouter.com/v1/models')).toBe('trustedrouter');
    expect(detectPlatformByUrlHint('https://trustedrouter.com.evil.example.com/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://evil.example.com/trustedrouter/v1/models')).toBeUndefined();
    expect(detectPlatformByUrlHint('https://evil.example.com/?next=https://api.trustedrouter.com/v1/models')).toBeUndefined();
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
    'oneapi', 'One API', ' ONE-api ', 'One_api', 'ONE HUB', 'onehub',
    'done-hub', 'donehub', 'Done_Hub', 'Veloera', 'Gemini CLI', 'gemini-cli', 'gemini_cli',
  ])('退出的平台标识 %s 只用于清理与输入校验', (value) => {
    expect(isRetiredPlatform(value)).toBe(true);
    expect(hasRetiredPlatformBrand(`Dashboard | ${value}`)).toBe(true);
    expect(isRetiredPlatform(`Dashboard | ${value}`)).toBe(false);
  });

  it.each(['new-api', 'google', 'gemini', 'antigravity', 'someoneapi', 'donehub2', '', null, 2])(
    '不把 %s 当作已退出平台',
    (value) => {
      expect(isRetiredPlatform(value)).toBe(false);
      expect(hasRetiredPlatformBrand(value)).toBe(false);
    },
  );

  it.each([
    'https://one-api.example.test',
    'https://cloudcode-pa.googleapis.com/v1internal',
    'https://onehub.example.test',
    'https://donehub.example.test',
    'https://veloera.example.test',
  ])('不再从 %s 自动推断平台', (url) => {
    expect(detectPlatformByUrlHint(url)).toBeUndefined();
    expect(shouldSkipPlatformProbe(url)).toBe(true);
  });

  it.each(['https://someoneapi.example.test', 'https://example.test/onehub', 'https://example.test/?q=donehub'])(
    '忽略非品牌主机标识 %s',
    (url) => expect(shouldSkipPlatformProbe(url)).toBe(false),
  );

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
