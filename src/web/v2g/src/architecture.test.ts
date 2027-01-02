import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { build, type Metafile } from 'esbuild';
import { assert, beforeAll, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../../../../', import.meta.url));
const workbench = 'src/web/v2g/src/';
const entry = workbench + 'main.tsx';
const demo = workbench + 'demo/';
const api = 'src/web/api.ts';
const transport = 'src/web/apiTransport.ts';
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

function browserProgram(files: Iterable<string>) {
  return ts.createProgram(Array.from(files, file => resolve(root, file)), {
    noResolve: true, types: [], allowJs: true, target: ts.ScriptTarget.ESNext,
    lib: ['lib.es5.d.ts', 'lib.dom.d.ts'],
    moduleDetection: ts.ModuleDetectionKind.Force, moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.Preserve, paths: { '@/*': [resolve(root, workbench, '*')] },
  });
}

function browserCandidates(sources: Map<string, string[]>) {
  // 只对提到浏览器名称的源文件做初筛。无法确定的引用仍交给完整的 DOM 类型检查。
  const program = browserProgram(sources.keys());
  const checker = program.getTypeChecker();
  const candidates = new Set<string>();
  for (const [file, names] of sources) {
    function visit(node: ts.Node): boolean {
      if (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) {
        if (!names.includes(node.text)) return false;
        const property = node.parent;
        if (!ts.isPropertyAssignment(property)) return true;
        if (property.name === node) return !ts.isArrowFunction(property.initializer);
        // 只排除期望类型和实际类型都明确为 string 的标签，不猜测注解、导入或断言的写法。
        return !ts.isStringLiteralLike(node) || checker.getContextualType(node)?.flags !== ts.TypeFlags.String
          || checker.getTypeAtLocation(property.name).flags !== ts.TypeFlags.String;
      }
      return ts.forEachChild(node, visit) || false;
    }
    if (visit(program.getSourceFile(resolve(root, file))!)) candidates.add(file);
  }
  return candidates;
}

it('间接调用进入符号检查，普通字符串字典不触发全量解析', ({ onTestFinished }) => {
  const dir = mkdtempSync(resolve(tmpdir(), 'metapi-browser-'));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  const sources = new Map<string, string[]>();
  function add(name: string, code: string) {
    const file = resolve(dir, name);
    writeFileSync(file, code);
    sources.set(file, ['fetch']);
  }
  add('assign.ts', 'let send; ({ fetch: send } = window); send("/")');
  add('frozen.ts', 'const keys = Object.freeze({ request: "fetch" }); globalThis[keys.request]("/")');
  add('template.ts', 'globalThis[`fetch${""}`]("/")');
  add('imported.ts', 'import type { Keys } from "./keys"; const keys: Keys = { request: "fetch" }; globalThis[keys.request]("/")');
  add('dom.ts', `
    type RequestKey = typeof globalThis extends { location: unknown } ? Lowercase<"FETCH"> : string;
    const keys: { request: RequestKey } = { request: "fetch" };
    globalThis[keys.request]("/");
  `);
  for (const tag of ['type', 'satisfies']) {
    add(tag + '.js', `/** @${tag} {{ request: "fetch" }} */\nconst keys = { request: "fetch" }; globalThis[keys.request]("/")`);
  }
  const expected = new Set(sources.keys());
  add('labels.ts', 'const labels: Record<string, string> = { label: "fetch" };');
  expect(browserCandidates(sources)).toEqual(expected);
});

it('聚合不访问浏览器，页面通过会话传输请求，不在浏览器存业务数据，兼容局域网 HTTP', () => {
  const scripts = [...reachable].filter(file => /\.[cm]?[jt]sx?$/.test(file));
  const requestNames = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource'];
  const pageNames = ['clipboard', 'subtle', 'randomUUID'];
  const globals = ['window', 'document', 'self', 'navigator', 'localStorage', 'sessionStorage'];
  // 翻译和注释里的 fetch 等词很常见。先找可用作引用的语法节点，再解析符号和跨模块别名。
  const sources = new Map<string, string[]>();
  for (const file of scripts) {
    if (file === transport) continue;
    const code = readFileSync(resolve(root, file), 'utf8');
    const names = [
      ...requestNames,
      ...(file.startsWith(workbench) ? ['setItem', ...pageNames] : []),
      ...(aggregation.has(file) ? globals : []),
    ];
    if (names.some(name => code.includes(name))) sources.set(file, names);
  }
  const candidates = browserCandidates(sources);
  if (!candidates.size) return;
  // 保留可达模块间的别名。独立打包的 JS 文件也不应互相覆盖全局声明。
  const program = browserProgram(scripts);
  const checker = program.getTypeChecker();
  const browser = (node: ts.Node | undefined) => node && program.isSourceFileDefaultLibrary(node.getSourceFile());
  for (const file of scripts) {
    // 浏览器函数可能由一个模块导出，在另一个模块用别名调用。
    if (file === transport || !(candidates.has(file) || modules[file].imports.some(edge => candidates.has(edge.path)))) continue;
    const page = file.startsWith(workbench);
    const restricted = new Set([
      ...(aggregation.has(file) ? ['fetch', ...globals] : []),
      ...(page ? pageNames : []),
    ]);
    function checkReference(name: string, symbol?: ts.Symbol) {
      if (restricted.has(name) && symbol?.declarations?.some(browser)) assert.fail(file + ' 直接使用了 ' + name);
    }
    function visit(node: ts.Node) {
      if (ts.isTypeNode(node)) return;
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const declaration = checker.getResolvedSignature(node)?.getDeclaration();
        if (declaration && browser(declaration)) {
          const name = ts.isNewExpression(node)
            ? checker.getTypeAtLocation(node).symbol?.name : declaration.name?.getText();
          if (name && requestNames.includes(name)) {
            assert.fail(file + ' 直接使用了 ' + name);
          }
          if (page && name === 'setItem') assert.fail(file + ' 直接写入浏览器存储');
          if (page && name === 'randomUUID') assert.fail(file + ' 直接使用了 randomUUID');
        }
      }
      if (ts.isShorthandPropertyAssignment(node)) {
        checkReference(node.name.text, checker.getShorthandAssignmentValueSymbol(node));
      } else if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
        const key = node.propertyName ?? node.name;
        if (ts.isIdentifier(key) || ts.isStringLiteralLike(key)) {
          checkReference(key.text, checker.getTypeAtLocation(node.parent).getProperty(key.text));
        }
      } else if (ts.isElementAccessExpression(node)) {
        const key = checker.getTypeAtLocation(node.argumentExpression);
        if (key.isStringLiteral()) checkReference(key.value, checker.getTypeAtLocation(node.expression).getProperty(key.value));
      } else if ((ts.isIdentifier(node) || ts.isStringLiteralLike(node)) && restricted.has(node.text)) {
        checkReference(node.text, checker.getSymbolAtLocation(node));
      }
      ts.forEachChild(node, visit);
    }
    visit(program.getSourceFile(resolve(root, file))!);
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
  expect(imports.length).toBeGreaterThan(0);

  // 只编译入口，检查开关两侧是否还引用演示模块。完整产物由 Vite 构建检查。
  for (const enabled of [true, false]) {
    const { metafile } = await build({
      absWorkingDir: root, entryPoints: [entry], bundle: true, external: ['*'],
      write: false, metafile: true, define: { ...keepNodeEnv, __METAPI_DEMO__: String(enabled) },
    });
    const loaded = new Set(metafile.inputs[entry].imports.map(edge => edge.path));
    for (const path of imports) expect(loaded.has(path), path).toBe(enabled);
  }
});
