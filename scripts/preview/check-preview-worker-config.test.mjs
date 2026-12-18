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

it.each([
  ['docs', { directory: './dist/docs', not_found_handling: 'single-page-application' }],
  ['storybook', { directory: './dist/storybook', not_found_handling: 'single-page-application' }],
  ['demo', { directory: './dist/demo' }],
  ['demo', { directory: './dist/demo', not_found_handling: '404-page' }],
  ['demo', { directory: './dist/demo', not_found_handling: 'single-page-application', run_worker_first: true }],
  ['demo', { directory: './dist/demo', not_found_handling: 'single-page-application', binding: 'ASSETS' }],
  ['demo', { directory: './dist/storybook', not_found_handling: 'single-page-application' }],
])('only the demo site falls back to index.html: rejects %s assets %j', (site, assets) => {
  expect(() => checkConfig(site, { ...config(site), assets })).toThrow();
});

it('rejects sites outside the preview list', () => {
  expect(() => checkConfig('web', { ...config('demo'), name: 'metapi-web-preview', assets: { directory: './dist/web' } })).toThrow();
});
