import { expect, it } from 'vitest';
import { containsModelCredential, sanitizeDisplayText } from './adminDataSupport.js';

it('裸 JWT 和连字符后的 JWT 均脱敏并从模型搜索排除', () => {
  const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.test-signature';
  for (const prefix of ['', 'prefix-', 'vendor-name-']) {
    expect(sanitizeDisplayText(prefix + jwt)).toBe(prefix + '[redacted]');
    expect(containsModelCredential(prefix + jwt)).toBe(true);
  }
  const partial = 'prefix-eyJheader.only-payload';
  expect(sanitizeDisplayText(partial)).toBe(partial);
  expect(containsModelCredential(partial)).toBe(false);
});

it('模型名排除 OpenRouter 密钥，同时保留合法的 sk- 前缀', () => {
  for (const size of [32, 64]) {
    const key = 'sk-or-v1-' + 'aB01'.repeat(size / 4);
    expect(containsModelCredential(key)).toBe(true);
    expect(sanitizeDisplayText(key)).toBe('[redacted]');
  }
  expect(containsModelCredential('sk-model-v1')).toBe(false);
  expect(containsModelCredential('sk-or-v1-instruct')).toBe(false);
});

it('普通 JSON、转义 JSON、查询参数和认证方案只隐藏凭据，保留业务字段', () => {
  for (const field of [
    '{"sessionToken":"secret-value"}',
    '{\\"access_token\\":\\"secret-value\\"}',
    'session_token=secret-value',
    'private_key="secret-value with spaces"',
    'Authorization: Token secret-value',
    'Authorization: Custom\t"secret-value with spaces"',
    'Authorization: Basic secret-value',
    '{"authorization":"Token secret-value"}',
    'access_token=Bearer secret-value',
    'X-Metapi-Auth=secret-value',
  ]) {
    const displayed = sanitizeDisplayText(field + ', max_tokens: 4096');
    expect(displayed).toContain('[redacted]');
    expect(displayed).not.toContain('secret-value');
    expect(displayed).toContain('max_tokens: 4096');
  }
});

it('大量相邻的伪前缀和转义符不会吞掉普通文本或漏掉末尾凭据', () => {
  const prefix = 'x-metapi-'.repeat(10_000) + ' ' + 'eyJ-'.repeat(10_000) + '\\'.repeat(10_000);
  expect(containsModelCredential(prefix)).toBe(false);
  expect(sanitizeDisplayText(prefix + ' session_token=secret-value')).toEqual(prefix + ' [redacted]');
});
