import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import { expect, it } from 'vitest';

it('浏览器从共享入口加载任务契约时不引入服务端实现', async () => {
  const { metafile } = await build({
    entryPoints: [fileURLToPath(new URL('./backgroundTaskEvents.js', import.meta.url))],
    bundle: true,
    platform: 'browser',
    write: false,
    metafile: true,
  });
  const inputs = Object.keys(metafile.inputs).map(file => file.replaceAll('\\', '/'));
  expect(inputs.some(file => file.endsWith('src/shared/backgroundTaskEvents.js'))).toBe(true);
  expect(inputs.filter(file => file.includes('src/server/'))).toEqual([]);
});
