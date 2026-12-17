import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, resolve } from 'node:path';
import { JSDOM } from 'jsdom';
import { build, loadConfigFromFile, normalizePath } from 'vite';
import { afterEach, describe, expect, it, vi } from 'vitest';

const root = process.cwd();
const require = createRequire(resolve(root, 'package.json'));

const fixtures: string[] = [];
function versionFixture(version: string) {
  const dir = realpathSync(mkdtempSync(resolve(tmpdir(), 'metapi-web-version-')));
  fixtures.push(dir);
  for (const name of ['scripts', 'node_modules']) symlinkSync(resolve(root, name), resolve(dir, name), 'junction');
  for (const name of [
    'vite.config.ts',
    'src/web/v2g/vite.config.ts',
    'src/shared/urlNormalization.js',
    'src/web/devProxyTarget.ts',
    'src/web/index.html',
    'src/web/v2g/index.html',
  ]) {
    const target = resolve(dir, name);
    mkdirSync(dirname(target), { recursive: true });
    copyFileSync(resolve(root, name), target);
  }
  writeFileSync(resolve(dir, 'package.json'), JSON.stringify({ type: 'module', version }));
  return dir;
}

afterEach(() => {
  vi.unstubAllEnvs();
  for (const dir of fixtures.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('按发行版本选择管理前端', () => {
  it.each([
    ['1.4.0', 'src/web', './main.tsx'],
    ['1.4.1-dev.2', 'src/web', './main.tsx'],
    ['2.0.0', 'src/web/v2g', '/src/main.tsx'],
    ['2.1.0-dev.10', 'src/web/v2g', '/src/main.tsx'],
  ])('%s 的开发与正式构建使用同一入口', async (version, source, entry) => {
    const dir = versionFixture(version);
    vi.stubEnv('DEV_PROXY_TARGET', 'http://127.0.0.1:4401');
    vi.stubEnv('FRONTEND_PORT', '5182');
    for (const command of ['serve', 'build'] as const) {
      const result = await loadConfigFromFile({ command, mode: 'test' }, resolve(dir, 'vite.config.ts'));
      const config = result!.config;
      expect(config.root).toBe(resolve(dir, source));
      expect(config.publicDir).toBe(resolve(dir, 'src/web/public'));
      expect(config.build?.outDir).toBe(resolve(dir, 'dist/web'));
      expect(config.build?.emptyOutDir).toBe(true);
      const isV2 = source === 'src/web/v2g';
      expect(config.resolve?.alias).toEqual(isV2 ? { '@': resolve(dir, source, 'src') } : undefined);
      expect(config.resolve?.dedupe).toEqual(['react', 'react-dom']);
      expect(config.optimizeDeps?.entries).toEqual(['index.html']);
      expect(config.server?.port).toBe(5182);
      for (const route of ['^/healthz$', '^/api($|/)', '^/monitor-proxy($|/)', '^/v1($|/)']) {
        expect(config.server?.proxy?.[route]).toMatchObject({ target: 'http://127.0.0.1:4401', changeOrigin: true });
      }
      expect(readFileSync(resolve(config.root!, 'index.html'), 'utf8')).toContain(`src="${entry}"`);
      expect(config.plugins?.flat().some((plugin) => plugin && 'name' in plugin && /snapshot/i.test(plugin.name))).toBe(false);
      expect(config.define).toEqual({ __METAPI_DEMO__: 'false' });
      expect(config.plugins?.flat().some((plugin) => plugin && 'name' in plugin && plugin.name === 'metapi-demo-worker')).toBe(false);
      expect(config.preview).toBeUndefined();
    }
  });

  it.each(['1.4.0', '2.0.0'])('%s 的演示模式固定构建 2.x 管理端，接口全部交给 MSW', async (version) => {
    const dir = versionFixture(version);
    vi.stubEnv('DEV_PROXY_TARGET', 'http://127.0.0.1:4401');
    vi.stubEnv('FRONTEND_PORT', '5182');
    for (const command of ['serve', 'build'] as const) {
      const config = (await loadConfigFromFile({ command, mode: 'demo' }, resolve(dir, 'vite.config.ts')))!.config;
      expect(config.root).toBe(resolve(dir, 'src/web/v2g'));
      expect(config.resolve?.alias).toEqual({ '@': resolve(dir, 'src/web/v2g/src') });
      expect(config.build?.outDir).toBe(resolve(dir, 'dist/web-demo'));
      expect(config.define).toEqual({ __METAPI_DEMO__: 'true' });
      expect(config.server?.proxy).toBeUndefined();
      expect(config.server?.port).toBe(5174);
      expect(config.preview?.port).toBe(4174);
      expect(config.plugins?.flat().filter((plugin) => plugin && 'name' in plugin && plugin.name === 'metapi-demo-worker')).toHaveLength(1);
    }
  });

  it('正式构建删掉演示分支和 Worker，演示构建才包含它们', async () => {
    const dir = versionFixture('2.0.0');
    const source = resolve(dir, 'src/web/v2g/src');
    mkdirSync(source, { recursive: true });
    writeFileSync(resolve(source, 'demo-only.js'), "export const marker = 'metapi-demo-only-marker';");
    const entry = resolve(source, 'gate.js');
    writeFileSync(entry, [
      'if (__METAPI_DEMO__) {',
      "  void import('./demo-only.js').then(({ marker }) => console.log(marker));",
      '} else {',
      "  console.log('formal');",
      '}',
    ].join('\n'));
    const outputs = async (mode: string) => {
      const result = await build({
        configFile: resolve(dir, 'vite.config.ts'),
        mode,
        logLevel: 'silent',
        build: { write: false, rollupOptions: { input: entry } },
      });
      return (Array.isArray(result) ? result : [result]).flatMap((item) => 'output' in item ? item.output : []);
    };
    const hasMarker = (items: Awaited<ReturnType<typeof outputs>>) =>
      items.some((item) => item.type === 'chunk' && item.code.includes('metapi-demo-only-marker'));

    const formal = await outputs('production');
    expect(formal.map((item) => item.fileName)).not.toContain('mockServiceWorker.js');
    expect(formal.filter((item) => item.type === 'chunk')).toHaveLength(1);
    expect(hasMarker(formal)).toBe(false);

    const demo = await outputs('demo');
    expect(demo.map((item) => item.fileName)).toContain('mockServiceWorker.js');
    expect(hasMarker(demo)).toBe(true);
  });

  it.each(['v2.0.0', '1.0.0-rc.1', '3.0.0'])('无法映射 %s 时停止构建', async (version) => {
    const config = resolve(versionFixture(version), 'vite.config.ts');
    await expect(loadConfigFromFile({ command: 'build', mode: 'test' }, config)).rejects.toThrow(/package.json release version|No web entry/);
  });

  it.each([
    ['1.4.0', 'src/web/v2g/src/pages/translations.js'],
    ['2.0.0', 'src/web/pages/Settings.js'],
  ])('%s 拒绝共享模块间接引入另一套页面', async (version, foreignPath) => {
    const dir = versionFixture(version);
    const foreign = resolve(dir, foreignPath);
    mkdirSync(dirname(foreign), { recursive: true });
    writeFileSync(foreign, 'export const page = "inactive";');
    writeFileSync(resolve(dir, 'src/web/shared.js'), `export { page } from './${foreignPath.slice('src/web/'.length)}';`);
    const entry = resolve(dir, 'src/web/entry.js');
    writeFileSync(entry, "import { page } from './shared.js'; console.log(page);");
    await expect(build({
      configFile: resolve(dir, 'vite.config.ts'),
      logLevel: 'silent',
      build: { write: false, rollupOptions: { input: entry } },
    })).rejects.toThrow(/module from the other web release/);
  });

  it('原版首屏静态依赖不含 VisActor，图表分包不携带共享运行时', async () => {
    const dir = versionFixture('1.4.0');
    vi.stubEnv('NODE_ENV', 'production');
    const result = await build({
      root: resolve(root, 'src/web'),
      configFile: resolve(dir, 'vite.config.ts'),
      logLevel: 'silent',
      build: { write: false },
    });
    if (Array.isArray(result) || !('output' in result)) throw new Error('应生成单份 Web 构建产物');
    const html = result.output.find((file) => file.fileName === 'index.html');
    if (html?.type !== 'asset') throw new Error('缺少入口 HTML');
    const document = JSDOM.fragment(String(html.source));
    const chunks = result.output.filter((file) => file.type === 'chunk');
    const byName = new Map(chunks.map((chunk) => [chunk.fileName, chunk]));
    const initial = new Set<string>();
    for (const tag of document.querySelectorAll('script[src], link[rel~="modulepreload"][href]')) {
      const path = tag.getAttribute('src') ?? tag.getAttribute('href')!;
      initial.add(path.replace(/^\.?\//, ''));
    }
    expect(initial.size).toBeGreaterThan(0);
    // Set 迭代也会访问新增的依赖。只跟随静态 imports，允许图表组件动态加载。
    for (const name of initial) {
      const chunk = byName.get(name);
      if (!chunk) throw new Error('找不到入口依赖 ' + name);
      for (const dependency of chunk.imports) initial.add(dependency);
    }

    const charts = chunks.filter((chunk) => chunk.moduleIds.some((id) => normalizePath(id).includes('/@visactor/')));
    expect(charts.length).toBeGreaterThan(0);
    for (const chunk of charts) {
      expect.soft(initial).not.toContain(chunk.fileName);
      const runtime = chunk.moduleIds.map(normalizePath).filter((id) => /\/node_modules\/(react|react-dom|scheduler)\//.test(id));
      expect.soft(runtime, chunk.fileName).toEqual([]);
    }
  }, 60_000);

  it('原版 Tailwind 只生成本系列的工具类', async () => {
    const dir = versionFixture('1.4.0');
    const web = resolve(dir, 'src/web');
    copyFileSync(resolve(root, 'src/web/index.css'), resolve(web, 'index.css'));
    writeFileSync(resolve(web, 'legacy.html'), '<div class="z-[98761]"></div>');
    writeFileSync(resolve(web, 'v2g/modern.html'), '<div class="z-[98762]"></div>');
    await build({
      configFile: resolve(dir, 'vite.config.ts'),
      logLevel: 'silent',
      build: { rollupOptions: { input: resolve(web, 'index.css'), output: { assetFileNames: 'web.css' } } },
    });
    const css = readFileSync(resolve(dir, 'dist/web/web.css'), 'utf8');
    expect(css).toMatch(/z-index:\s*98761/);
    expect(css).not.toMatch(/z-index:\s*98762/);
  });

  it.each(['README.md', 'README_CN.md'])('%s 的技术栈与根安装和两条发行线一致', (name) => {
    const readme = readFileSync(resolve(root, name), 'utf8');
    const major = require('react/package.json').version.split('.')[0];
    expect(readme.match(/\[React (\d+)\]\(https:\/\/react\.dev\)/)?.[1]).toBe(major);
    expect(readme).toMatch(/1\.x[^|\n]*\[VChart\]/);
    expect(readme).toMatch(/2\.x[^|\n]*\[Liquid Charts\]/);
  });

  it('根安装统一 React 19、renderer 与 types，生产不要求嵌套安装', () => {
    const reactVersion = require('react/package.json').version as string;
    expect(reactVersion).toMatch(/^19\./);
    expect(require('react-dom/package.json').version).toBe(reactVersion);
    expect(require('react-test-renderer/package.json').version).toBe(reactVersion);
    expect(require('@types/react/package.json').version).toMatch(/^19\./);
    expect(require('@types/react-dom/package.json').version).toMatch(/^19\./);
    expect(require('@types/react-test-renderer/package.json').version).toMatch(/^19\./);
    for (const consumer of ['react-dom', 'react-test-renderer', '@animate-ui/react', '@base-ui/react', '@visx/shape', 'motion', '@visactor/react-vchart', '@dnd-kit/core']) {
      const fromConsumer = createRequire(realpathSync(resolve(root, 'node_modules', consumer, 'package.json')));
      expect(fromConsumer.resolve('react'), consumer).toBe(require.resolve('react'));
    }
    expect(existsSync(resolve(root, 'src/web/v2g/package.json'))).toBe(false);
    expect(existsSync(resolve(root, 'src/web/v2g/package-lock.json'))).toBe(false);
    expect(existsSync(resolve(root, 'src/web/v2g/node_modules'))).toBe(false);
    const manifest = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));
    expect(manifest.scripts['build:web']).toContain('vite build');
    expect(manifest.scripts['build:demo']).toBe('vite build --mode demo');
    expect(manifest.scripts['install:v2g']).toBeUndefined();
  });
});
