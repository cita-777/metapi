import { readFileSync, readdirSync } from 'node:fs';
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

function mayReferenceBrowser(file: string, code: string, names: string[]) {
  function visit(node: ts.Node): boolean {
    if (ts.isIdentifier(node) || ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) {
      if (!names.includes(node.text)) return false;
      const property = node.parent;
      if (!ts.isPropertyAssignment(property)) return true;
      // 客户端的 fetch 回调只定义方法，解构赋值中的 fetch 则可能绑定浏览器函数。
      if (property.name === node) return !ts.isArrowFunction(property.initializer);
      // 未注解的对象属性和普通字符串字典会拓宽。其他注解（包括外部类型和 JSDoc）可能保留字面量。
      const declaration = property.parent.parent;
      if (ts.isIdentifier(node) || !ts.isVariableDeclaration(declaration)) return true;
      const type = declaration.type ?? ts.getJSDocType(declaration);
      if (!type) return false;
      return !(ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName)
        && type.typeName.text === 'Record' && type.typeArguments?.[1]?.kind === ts.SyntaxKind.StringKeyword);
    }
    return ts.forEachChild(node, visit) || false;
  }
  return visit(ts.createSourceFile(file, code, ts.ScriptTarget.Latest, true));
}

it('间接使用的浏览器名称也会进入符号检查', () => {
  for (const source of [
    'let send; ({ fetch: send } = window); send("/")',
    'const keys = Object.freeze({ request: "fetch" }); globalThis[keys.request]("/")',
    'globalThis[`fetch${""}`]("/")',
    'import type { Keys } from "./keys"; const keys: Keys = { request: "fetch" }; globalThis[keys.request]("/")',
  ]) {
    expect(mayReferenceBrowser('page.ts', source, ['fetch']), source).toBe(true);
  }
  const source = '/** @type {{ request: "fetch" }} */\nconst keys = { request: "fetch" }; globalThis[keys.request]("/")';
  expect(mayReferenceBrowser('page.js', source, ['fetch'])).toBe(true);
});

it('聚合不访问浏览器，页面通过会话传输请求，不在浏览器存业务数据，兼容局域网 HTTP', () => {
  const scripts = [...reachable].filter(file => /\.[cm]?[jt]sx?$/.test(file));
  const requestNames = ['fetch', 'XMLHttpRequest', 'WebSocket', 'EventSource'];
  const pageNames = ['clipboard', 'subtle', 'randomUUID'];
  const globals = ['window', 'document', 'self', 'navigator', 'localStorage', 'sessionStorage'];
  // 翻译和注释里的 fetch 等词很常见。先找可用作引用的语法节点，再解析符号和跨模块别名。
  const candidates = new Set(scripts.filter(file => {
    if (file === transport) return false;
    const code = readFileSync(resolve(root, file), 'utf8');
    const names = [
      ...requestNames,
      ...(file.startsWith(workbench) ? ['setItem', ...pageNames] : []),
      ...(aggregation.has(file) ? globals : []),
    ];
    if (!names.some(name => code.includes(name))) return false;
    return mayReferenceBrowser(file, code, names);
  }));
  if (!candidates.size) return;
  // 保留可达模块间的别名。独立打包的 JS 文件也不应互相覆盖全局声明。
  const program = ts.createProgram(scripts.map(file => resolve(root, file)), {
    noResolve: true, types: [], allowJs: true, target: ts.ScriptTarget.ESNext, lib: ['lib.es5.d.ts', 'lib.dom.d.ts'],
    moduleDetection: ts.ModuleDetectionKind.Force, moduleResolution: ts.ModuleResolutionKind.Bundler,
    jsx: ts.JsxEmit.Preserve, paths: { '@/*': [resolve(root, workbench, '*')] },
  });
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
