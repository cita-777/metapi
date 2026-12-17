import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

export const sites = ['docs', 'storybook', 'demo'];

// 演示站是 v2g 单页应用，直接打开 /routes 等深链接时要回落到 index.html；
// 文档和 Storybook 保持默认的纯静态行为。
const singlePageSites = new Set(['demo']);

export function checkConfig(site, config) {
  const date = config?.compatibility_date;
  if (!sites.includes(site) || typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date)
    || Number.isNaN(Date.parse(date)) || new Date(date).toISOString().slice(0, 10) !== date
    || !isDeepStrictEqual(config, {
      name: `metapi-${site}-preview`,
      compatibility_date: date,
      assets: singlePageSites.has(site)
        ? { directory: `./dist/${site}`, not_found_handling: 'single-page-application' }
        : { directory: `./dist/${site}` },
      workers_dev: true,
      preview_urls: true,
    })) {
    throw new Error('Invalid static preview Worker configuration');
  }
}

if (import.meta.main) {
  for (const site of sites) {
    const path = new URL(`../../deploy/preview/${site}.wrangler.jsonc`, import.meta.url);
    // 只接受 JSON 子集，禁用可执行入口、绑定和配置扩展。
    checkConfig(site, JSON.parse(readFileSync(path, 'utf8')));
  }
}
