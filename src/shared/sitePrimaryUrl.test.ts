import { describe, expect, it } from 'vitest';

import { analyzePrimarySiteUrl } from './sitePrimaryUrl.js';

describe('sitePrimaryUrl', () => {
  it('preserves long interior slash runs and trims only the suffix for invalid URLs', () => {
    const prefix = `not a valid url${'/'.repeat(100_000)}tail`;
    expect(analyzePrimarySiteUrl(` ${prefix}/// `)).toMatchObject({
      canonicalUrl: prefix, persistedUrl: prefix, matchedPath: '', action: 'unchanged',
    });
  });

  it('normalizes long valid paths without changing interior segments or root semantics', () => {
    const path = `/${'/'.repeat(100_000)}tail`;
    expect(analyzePrimarySiteUrl(`https://example.com${path}///?key=value#fragment`)).toMatchObject({
      canonicalUrl: `https://example.com${path}`, persistedUrl: `https://example.com${path}`, matchedPath: path,
    });
    expect(analyzePrimarySiteUrl(`https://example.com${'/'.repeat(100_000)}`)).toMatchObject({
      canonicalUrl: 'https://example.com', persistedUrl: 'https://example.com', matchedPath: '/',
    });
  });
  it('returns unchanged for empty, nullish, and invalid inputs', () => {
    expect(analyzePrimarySiteUrl('')).toMatchObject({
      canonicalUrl: '',
      persistedUrl: '',
      action: 'unchanged',
      matchedPath: '',
    });
    expect(analyzePrimarySiteUrl(null as unknown as string)).toMatchObject({
      canonicalUrl: '',
      persistedUrl: '',
      action: 'unchanged',
      matchedPath: '',
    });
    expect(analyzePrimarySiteUrl(undefined as unknown as string)).toMatchObject({
      canonicalUrl: '',
      persistedUrl: '',
      action: 'unchanged',
      matchedPath: '',
    });
    expect(analyzePrimarySiteUrl(' not a valid url/// ')).toMatchObject({
      canonicalUrl: 'not a valid url',
      persistedUrl: 'not a valid url',
      action: 'unchanged',
      matchedPath: '',
    });
  });

  it('returns unchanged for root-only urls', () => {
    expect(analyzePrimarySiteUrl('https://example.com/')).toMatchObject({
      canonicalUrl: 'https://example.com',
      persistedUrl: 'https://example.com',
      action: 'unchanged',
      matchedPath: '/',
    });
  });

  it('auto-strips known non-api request suffixes to the host root', () => {
    expect(analyzePrimarySiteUrl('https://api.openai.com/v1/messages?trace=1#frag')).toMatchObject({
      canonicalUrl: 'https://api.openai.com/v1/messages',
      persistedUrl: 'https://api.openai.com',
      action: 'auto_strip_known_api_suffix',
      matchedPath: '/v1/messages',
    });
  });

  it('preserves api-prefixed paths and marks them as warnings', () => {
    expect(analyzePrimarySiteUrl('api.example.com/api/v1/models')).toMatchObject({
      canonicalUrl: 'https://api.example.com/api/v1/models',
      persistedUrl: 'https://api.example.com/api/v1/models',
      action: 'preserve_api_path',
      matchedPath: '/api/v1/models',
    });
  });

  it('preserves known semantic paths without warnings', () => {
    expect(analyzePrimarySiteUrl('https://chatgpt.com/backend-api/codex/')).toMatchObject({
      canonicalUrl: 'https://chatgpt.com/backend-api/codex',
      persistedUrl: 'https://chatgpt.com/backend-api/codex',
      action: 'preserve_semantic_path',
      matchedPath: '/backend-api/codex',
    });
  });

  it('preserves unknown non-api paths and marks them as warnings', () => {
    expect(analyzePrimarySiteUrl('https://gateway.example.com/custom-base')).toMatchObject({
      canonicalUrl: 'https://gateway.example.com/custom-base',
      persistedUrl: 'https://gateway.example.com/custom-base',
      action: 'preserve_unknown_path',
      matchedPath: '/custom-base',
    });
  });
});

it.each(['/v1/models', '/v1/chat/completions', '/v1/responses', '/v1/messages', '/v1beta/models'])('strips endpoint %s while preserving named-preset deployment prefixes', (path) => {
  expect(analyzePrimarySiteUrl(`https://example.test${path}`, { preservePath: true }).persistedUrl).toBe('https://example.test');
  expect(analyzePrimarySiteUrl('https://example.test/v1', { preservePath: true }).persistedUrl).toBe('https://example.test/v1');
  expect(analyzePrimarySiteUrl('https://example.test/v1beta', { preservePath: true }).persistedUrl).toBe('https://example.test/v1beta');
});
