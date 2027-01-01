import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build, transformSync, type Metafile } from 'esbuild';
import ts from 'typescript';
import { assert, beforeAll, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../../../../', import.meta.url));
const workbench = 'src/web/v2g/src/';
const entry = workbench + 'main.tsx';
const demo = workbench + 'demo/';
const api = 'src/web/api.ts';
const transport = 'src/web/apiTransport.ts';
const read = (name: string) => readFileSync(resolve(root, name), 'utf8');
// 防止 esbuild 在浏览器模式下默认代入 development，漏掉生产分支的依赖。
const keepNodeEnv = { 'process.env.NODE_ENV': 'process.env.NODE_ENV' };

let modules: Metafile['inputs'];
const aggregation = new Set(['src/shared/routingInsightAggregation.ts']);
const reachable = new Set([entry, ...aggregation]);

beforeAll(async () => {
  // 一次收集真实运行时依赖，包括懒加载和转发。额外纳入 Storybook 和没有从入口加载的文件，
  // 以便检查它们对演示数据的引用。聚合独立检查，无需工作台主动导入。
  const sources = readdirSync(resolve(root, 'src/web'), { recursive: true })
    .map(file => 'src/web/' + String(file).replaceAll('\\', '/'))
    .filter(file => /\.[cm]?[jt]sx?$/.test(file) && !/\.test\.|\.d\.ts$|\/node_modules\//.test(file));
  sources.push(...aggregation);
  const { metafile } = await build({
    absWorkingDir: root,
    stdin: { contents: sources.map(file => 'import ' + JSON.stringify('./' + file)).join(';\n'), resolveDir: root },
    bundle: true, write: false, metafile: true, outdir: 'dist/web',
    packages: 'external', format: 'esm', jsx: 'automatic',
    define: keepNodeEnv,
    alias: { '@': resolve(root, workbench) },
    logOverride: { 'unsupported-dynamic-import': 'error', 'unsupported-require-call': 'error' },
  });
  modules = metafile.inputs;
  for (const files of [reachable, aggregation]) {
    for (const file of files) {
      for (const edge of modules[file].imports) {
        if (!edge.external) files.add(edge.path);
      }
    }
  }
}, 15_000);

it('工作台与聚合不加载服务端或数据库，聚合独立于界面，所有管理请求共用同一会话客户端', () => {
  const clients = new Set<string>();
  const transports = new Set<string>();
  for (const file of reachable) {
    expect(file).not.toMatch(/^src\/(?:server\/|web\/(?:pages\/|(?:main|App)\.tsx$))/);
    expect(file).not.toMatch(/\/v2g\/src\/state\/(?:data|store)\.[jt]sx?$|snapshot.*\.json$/i);
    for (const { path } of modules[file].imports) {
      if (aggregation.has(file)) expect(path, file).not.toMatch(/^(?:src\/(?:web|desktop)|react|react-dom|react-router-dom|vue|lucide-react|@[^/]+\/react)(?:\/|$)/);
      expect(path, file).not.toMatch(/^(?:node:|virtual:|(?:@trpc\/server|fastify|@fastify|effect|@effect|drizzle-orm|better-sqlite3|mysql2|pg|@db|@services)(?:\/|$))/);
      if (/^@trpc\/client(?:\/|$)/.test(path)) clients.add(file);
      if (path === transport) transports.add(file);
    }
  }
  expect([...clients]).toEqual([api]);
  expect([...transports]).toEqual([api]);
});

function browserPath(node: ts.Expression) {
  const parts: string[] = [];
  while (!ts.isIdentifier(node)) {
    if (ts.isPropertyAccessExpression(node)) parts.unshift(node.name.text);
    else if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
      parts.unshift(node.argumentExpression.text);
    } else if (!ts.isParenthesizedExpression(node) && !ts.isNonNullExpression(node)) return '';
    node = node.expression;
  }
  if (!/^(?:window|globalThis|self)$/.test(node.text)) parts.unshift(node.text);
  return parts.join('.');
}

// esbuild 只替换未绑定的全局标识，保留 facts.window、局部变量和字符串。
const browserGlobals = Object.fromEntries(
  ['window', 'document', 'self', 'fetch', 'navigator', 'localStorage', 'sessionStorage']
    .flatMap(key => [[key, '__aggregationBrowser'], ['globalThis.' + key, '__aggregationBrowser']]),
);

it('聚合不访问浏览器，页面通过会话传输请求，不在浏览器存业务数据，兼容局域网 HTTP', () => {
  for (const file of Object.keys(modules)) {
    if ((!file.startsWith(workbench) && !reachable.has(file)) || file === transport || !/\.[cm]?[jt]sx?$/.test(file)) continue;
    let source = read(file);
    const shared = aggregation.has(file);
    if (!/\b(fetch|XMLHttpRequest|WebSocket|EventSource|localStorage|sessionStorage|crypto|navigator)\b/.test(source)
      && !(shared && /\b(window|document|self)\b/.test(source))) continue;
    if (shared) {
      source = transformSync(source, { loader: file.endsWith('x') ? 'tsx' : 'ts', define: browserGlobals }).code;
    }
    const syntax = ts.createSourceFile(file, source, ts.ScriptTarget.Latest);
    function visit(node: ts.Node) {
      if (shared && ts.isIdentifier(node) && node.text === '__aggregationBrowser') assert.fail(file + ' 引用了浏览器全局变量');
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const call = browserPath(node.expression);
        expect(call, file).not.toMatch(/^(?:fetch|XMLHttpRequest|WebSocket|EventSource)$/);
        if (file.startsWith(workbench) && /^(?:localStorage|sessionStorage)\.setItem$/.test(call)) {
          expect(file).toBe(workbench + 'app/ThemePreferences.tsx');
          expect(call).toBe('localStorage.setItem');
          const key = node.arguments?.[0];
          expect(key && ts.isIdentifier(key) && key.text).toMatch(/^(?:THEME_MODE_STORAGE_KEY|CORBEL_PALETTE_STORAGE_KEY)$/);
        }
      }
      if (file.startsWith(workbench) && (ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node))) {
        expect(browserPath(node), file).not.toMatch(/^(?:crypto\.(?:randomUUID|subtle)|navigator\.clipboard)$/);
      }
      ts.forEachChild(node, visit);
    }
    visit(syntax);
  }
});

it('只有入口能动态加载演示代码，Storybook 只复用合成数据，MSW 不进入其他模块', async () => {
  const imports: string[] = [];
  for (const [file, info] of Object.entries(modules)) {
    if (file === '<stdin>' || file.startsWith(demo)) continue;
    for (const edge of info.imports) {
      expect(edge.path, file).not.toMatch(/^msw(?:\/|$)/);
      if (!edge.path.startsWith(demo)) continue;
      if (file.startsWith('src/web/v2g/.storybook/')) {
        expect(edge.path.startsWith(demo + 'fixtures/'), file).toBe(true);
      } else {
        expect(file).toBe(entry);
        expect(edge.kind).toBe('dynamic-import');
        assert.isDefined(edge.original);
        imports.push(edge.original);
      }
    }
  }
  expect(imports).toHaveLength(1);

  // 只编译入口，检查开关两侧是否还引用演示模块。完整产物由 Vite 构建检查。
  for (const enabled of [true, false]) {
    const { metafile } = await build({
      absWorkingDir: root, entryPoints: [entry], bundle: true, external: ['*'],
      write: false, metafile: true, define: { ...keepNodeEnv, __METAPI_DEMO__: String(enabled) },
    });
    expect(metafile.inputs[entry].imports.some(edge => edge.path === imports[0])).toBe(enabled);
  }
});

it('正式登录与会话逻辑不因演示模式改变', () => {
  for (const file of [
    'src/web/authSession.ts', transport, api,
    workbench + 'app/useAdminSession.ts', workbench + 'app/AuthScreen.tsx',
  ]) {
    expect(read(file), file).not.toMatch(/__METAPI_DEMO__|\bmsw\b|(?:^|[/'"])demo\/|DEMO_TOKEN|metapi-demo-session|import\.meta\.env\.MODE/);
  }
});
