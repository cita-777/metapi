import { readFileSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';

export const sites = ['docs', 'storybook'];

export function checkConfig(site, config) {
  const date = config?.compatibility_date;
  if (!sites.includes(site) || typeof date !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(date)
    || Number.isNaN(Date.parse(date)) || new Date(date).toISOString().slice(0, 10) !== date
    || !isDeepStrictEqual(config, {
      name: `metapi-${site}-preview`,
      compatibility_date: date,
      assets: { directory: `./dist/${site}` },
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
