import { expect, it } from 'vitest';
import { sanitizeDisplayText } from './adminDataSupport.js';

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
  expect(sanitizeDisplayText(prefix + ' session_token=secret-value')).toEqual(prefix + ' [redacted]');
});
