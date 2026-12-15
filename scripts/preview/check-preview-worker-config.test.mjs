import { readFileSync } from 'node:fs';
import { expect, it } from 'vitest';
import { checkConfig, sites } from './check-preview-worker-config.mjs';

function config(site) {
  return JSON.parse(readFileSync(new URL(`../../deploy/preview/${site}.wrangler.jsonc`, import.meta.url), 'utf8'));
}

it.each(sites)('accepts the checked-in %s assets-only configuration', site => {
  expect(() => checkConfig(site, config(site))).not.toThrow();
});

it.each([
  { main: 'src/worker.js' }, { routes: [] }, { route: 'invalid' },
  { vars: {} }, { kv_namespaces: [] }, { env: {} }, { build: { command: 'invalid' } },
  { assets: { directory: './dist/docs', binding: 'ASSETS' } },
  { assets: { directory: '../docs' } }, { name: 'metapi-storybook-preview' },
  { compatibility_date: '2026-02-30' }, { workers_dev: false }, { preview_urls: false },
])('rejects config override %j', override => {
  expect(() => checkConfig('docs', { ...config('docs'), ...override })).toThrow();
});
