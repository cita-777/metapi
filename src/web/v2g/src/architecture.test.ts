import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

const sourceRoot = fileURLToPath(new URL('.', import.meta.url));
const repositoryRoot = resolve(sourceRoot, '../../../..');
const relativeFile = (file: string) => relative(repositoryRoot, file).replaceAll('\\', '/');

// 擦除 type-only import 后检查真实运行时边，覆盖 re-export 和 lazy import。
function runtimeImports(source: string, file: string): string[] {
  const { outputText } = ts.transpileModule(source, {
    fileName: file,
    compilerOptions: {
      target: ts.ScriptTarget.ESNext,
      module: ts.ModuleKind.ESNext,
      jsx: ts.JsxEmit.Preserve,
    },
  });
  const syntax = ts.createSourceFile(file, outputText, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const imports: string[] = [];
  function visit(node: ts.Node) {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node))
      && node.moduleSpecifier && ts.isStringLiteralLike(node.moduleSpecifier)) {
      imports.push(node.moduleSpecifier.text);
    }
    if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
      const specifier = node.arguments[0];
      expect(specifier && ts.isStringLiteralLike(specifier), `${file}: 动态 import 必须可静态追踪`).toBe(true);
      if (specifier && ts.isStringLiteralLike(specifier)) imports.push(specifier.text);
    }
    ts.forEachChild(node, visit);
  }
  visit(syntax);
  return imports;
}

function resolveLocalImport(importer: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.') && !specifier.startsWith('@/')) return;
  const base = specifier.startsWith('@/')
    ? resolve(sourceRoot, specifier.slice(2))
    : resolve(dirname(importer), specifier);
  const withoutJs = base.replace(/\.[cm]?jsx?$/, '');
  const candidates = [
    base, `${withoutJs}.ts`, `${withoutJs}.tsx`, `${base}.js`, `${base}.jsx`,
    `${base}.json`, resolve(base, 'index.ts'), resolve(base, 'index.tsx'),
    resolve(base, 'index.js'),
  ];
  const resolved = candidates.find((candidate) => existsSync(candidate) && statSync(candidate).isFile());
  expect(resolved, `${relativeFile(importer)} 无法解析 ${specifier}`).toBeDefined();
  return resolved;
}

describe('管理端正式入口架构', () => {
  it.each([
    { series: '1.x', entry: 'src/web/main.tsx', pageDir: 'src/web/pages', suffix: '' },
    { series: '2.x', entry: 'src/web/v2g/src/main.tsx', pageDir: 'src/web/v2g/src/pages', suffix: 'Page' },
  ])('$series 入口独立加载本系列页面与公共 API', ({ series, entry, pageDir, suffix }) => {
    const isV2 = series === '2.x';
    const pending = [resolve(repositoryRoot, entry)];
    const visited = new Set<string>();
    while (pending.length > 0) {
      const file = pending.pop()!;
      if (visited.has(file)) continue;
      visited.add(file);
      const name = relativeFile(file);
      if (isV2) expect(name).not.toMatch(/^src\/web\/(?:App|main)\.tsx$|^src\/web\/pages\//);
      else expect(name).not.toMatch(/^src\/web\/v2g\//);
      expect(name).not.toMatch(/\/v2g\/src\/state\/(?:data|store)\.[jt]sx?$|snapshot.*\.json$/i);
      if (!/\.[cm]?[jt]sx?$/.test(file)) continue;
      const source = readFileSync(file, 'utf8');
      expect(source, name).not.toMatch(/virtual:metapi-v2|v2-preview\.snapshot|resetWorkspace|workspaceReducer|simulateRoute|simulateSiteSpeedMs/);
      if (isV2 && name !== 'src/web/apiTransport.ts') {
        expect(source, name).not.toMatch(/\b(?:fetch|XMLHttpRequest|WebSocket|EventSource)\s*\(/);
      }
      for (const specifier of runtimeImports(source, file)) {
        expect(specifier, name).not.toMatch(/^virtual:|^node:|better-sqlite3/);
        const imported = resolveLocalImport(file, specifier);
        if (imported === resolve(repositoryRoot, 'src/web/apiTransport.ts')) {
          expect(name, '只有公开 API client 能直接依赖内部 transport').toBe('src/web/api.ts');
        }
        if (imported) pending.push(imported);
      }
    }
    for (const page of ['Dashboard', 'Sites', 'Settings']) {
      expect(visited.has(resolve(repositoryRoot, pageDir, `${page}${suffix}.tsx`))).toBe(true);
    }
    expect(visited.has(resolve(repositoryRoot, 'src/web/api.ts'))).toBe(true);
    expect(visited.has(resolve(repositoryRoot, 'src/web/apiTransport.ts'))).toBe(true);
  }, 15_000);

  it('Dashboard 动作与筛选只通过共享控件，日期查询仍由页面做本地时区换算', () => {
    const dashboard = readFileSync(resolve(sourceRoot, 'pages/DashboardPage.tsx'), 'utf8');
    expect(dashboard).not.toMatch(/<button\b/);
    const logs = readFileSync(resolve(sourceRoot, 'pages/LogsPage.tsx'), 'utf8');
    const checkin = readFileSync(resolve(sourceRoot, 'pages/CheckinPage.tsx'), 'utf8');
    expect(logs).toContain('<FacetFilter');
    expect(logs).toContain('<DateTimeRange');
    expect(checkin).toContain('<DateTimeRange');
  });

  it('保留零玻璃材质、统一 UI 原语和页面依赖边界', () => {
    const files = readdirSync(sourceRoot, { recursive: true })
      .map((file) => String(file).replaceAll('\\', '/'))
      .filter((file) => /\.(?:tsx?|css)$/.test(file) && !file.includes('.test.') && !file.endsWith('.d.ts'));

    for (const file of files) {
      const source = readFileSync(resolve(sourceRoot, file), 'utf8');
      expect(source, file).not.toMatch(/@liqui-design\/glass|LiquiGlass|LiquiBackdrop|LiquiThemeProvider/);
      expect(source, file).not.toMatch(/backdrop-filter\s*:|backdrop-blur/);
      if (!file.startsWith('components/liquid-charts/')) {
        expect(source, `${file}: 字号使用主题刻度`).not.toMatch(/text-\[[\d.]+px\]/);
        expect(source, `${file}: 按钮使用共享尺寸`).not.toMatch(/\bcb-btn(?:-sm|-ink|-ghost)?\b/);
      }
      if (file.endsWith('.css')) continue;

      expect(source, file).not.toMatch(/\b(?:fetch|XMLHttpRequest|WebSocket|EventSource)\s*\(/);
      expect(source, file).not.toMatch(/from\s+['"][^'"]*(?:apiTransport|node:|better-sqlite3)/);
      expect(source, `${file}: 局域网 HTTP 下没有这些接口，改用 browser.ts 的 createUuid 和 copyToClipboard`)
        .not.toMatch(/crypto\.(?:randomUUID|subtle)|navigator\.clipboard/);
      if (file !== 'app/ThemePreferences.tsx') {
        expect(source, file).not.toMatch(/(?:localStorage|sessionStorage)\.setItem/);
      }
      if (file === 'app/ThemePreferences.tsx') {
        for (const match of source.matchAll(/localStorage\.setItem\(([^,]+),/g)) {
          expect(match[1], file).toMatch(/^(?:THEME_MODE_STORAGE_KEY|CORBEL_PALETTE_STORAGE_KEY)$/);
        }
      }
      if (!file.startsWith('components/ui/')) {
        expect(source, file).not.toMatch(/from\s+['"]@base-ui\/react/);
        expect(source, file).not.toMatch(/from\s+['"]@animate-ui\/react\/primitives/);
      }
      expect(source, file).not.toMatch(/from\s+['"](?:radix-ui|@radix-ui\/|sonner|cmdk)/);
      expect(source, file).not.toMatch(/from\s+['"][^'"]*(?:components\/glass\/|lib\/glass-)/);
      expect(source, file).not.toMatch(/<select\b|role=['"]listbox['"]/);
      if (!file.startsWith('components/liquid-charts/')) {
        expect(source, file).not.toMatch(/createPortal\(/);
      }
      if (file.startsWith('pages/')) {
        expect(source, `${file}: 日期和复选框使用共享控件`).not.toMatch(/<(?:input|Input)\b[^>]*type=['"](?:date|datetime-local|checkbox)['"]/s);
        // 文件选择保留浏览器能力，但不可把默认文件输入样式暴露到业务页面。
        for (const match of source.matchAll(/<(?:input|Input)\b[^>]*type=['"]file['"][^>]*>/gs)) {
          expect(match[0], file).toMatch(/\bhidden\b/);
        }
        for (const specifier of runtimeImports(source, file)) {
          expect(specifier, file).not.toMatch(/(?:^|\/)\w+Page(?:\.[jt]sx?)?$/);
        }
      }
    }
  });
});

describe('演示模式边界', () => {
  const webRoot = resolve(repositoryRoot, 'src/web');
  const demoRoot = resolve(sourceRoot, 'demo');
  const isInside = (root: string, file: string) => {
    const path = relative(root, file);
    return path === '' || (!path.startsWith('..') && !path.startsWith('/'));
  };
  // 只按路径判断是否指向 demo 目录，不要求目标存在，未被入口引用的文件也能检查。
  const importTarget = (importer: string, specifier: string) => {
    if (specifier.startsWith('@/')) return resolve(sourceRoot, specifier.slice(2));
    if (specifier.startsWith('.')) return resolve(dirname(importer), specifier);
    return undefined;
  };
  const webSources = readdirSync(webRoot, { recursive: true })
    .map((file) => resolve(webRoot, String(file)))
    .filter((file) => /\.[cm]?[jt]sx?$/.test(file) && !/\.test\.[cm]?[jt]sx?$/.test(file) && !file.endsWith('.d.ts'));

  it('MSW 只由 demo 目录引用；Storybook 只复用合成数据；正式代码只有入口能加载演示模块', () => {
    const entry = resolve(sourceRoot, 'main.tsx');
    const storybookRoot = resolve(sourceRoot, '../.storybook');
    const demoImporters: string[] = [];
    for (const file of webSources) {
      const source = readFileSync(file, 'utf8');
      // 避免为这两种导入再次编译整个前端。含转义字符的模块名也交给 TS 解析。
      if (!/demo|msw|\\[ux]/.test(source)) continue;
      const name = relativeFile(file);
      const inDemo = isInside(demoRoot, file);
      for (const specifier of runtimeImports(source, file)) {
        if (/^msw(?:\/|$)/.test(specifier)) {
          expect(inDemo, `${name}: 只有 demo 目录可以引用 ${specifier}`).toBe(true);
        }
        const target = importTarget(file, specifier);
        if (!target || inDemo || !isInside(demoRoot, target)) continue;
        if (isInside(storybookRoot, file)) {
          expect(isInside(resolve(demoRoot, 'fixtures'), target), `${name}: Storybook 只复用 demo/fixtures 的合成数据`).toBe(true);
          continue;
        }
        demoImporters.push(`${name} -> ${specifier}`);
      }
    }
    expect(demoImporters).toEqual([`${relativeFile(entry)} -> ./demo/start`]);
  });

  it('入口只在 __METAPI_DEMO__ 分支里动态加载演示模块，且不使用顶层 await', () => {
    const file = resolve(sourceRoot, 'main.tsx');
    const syntax = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
    const demoImports: ts.CallExpression[] = [];
    const topLevelAwaits: string[] = [];
    function visit(node: ts.Node, insideFunction: boolean) {
      if (ts.isImportDeclaration(node) && ts.isStringLiteralLike(node.moduleSpecifier)) {
        expect(node.moduleSpecifier.text, '演示模块不能静态导入').not.toMatch(/(?:^|\/)demo(?:\/|$)/);
      }
      if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
        const [specifier] = node.arguments;
        if (specifier && ts.isStringLiteralLike(specifier) && /(?:^|\/)demo(?:\/|$)/.test(specifier.text)) demoImports.push(node);
      }
      if (!insideFunction && (ts.isAwaitExpression(node) || (ts.isForOfStatement(node) && node.awaitModifier))) {
        topLevelAwaits.push(node.getText(syntax).slice(0, 60));
      }
      ts.forEachChild(node, (child) => visit(child, insideFunction || ts.isFunctionLike(node)));
    }
    visit(syntax, false);
    expect(topLevelAwaits).toEqual([]);
    expect(demoImports).toHaveLength(1);

    // 动态 import 必须落在 if (__METAPI_DEMO__) 的 then 分支里，正式构建才能整段删除。
    let node: ts.Node = demoImports[0];
    let gated = false;
    while (node.parent) {
      const parent: ts.Node = node.parent;
      if (ts.isIfStatement(parent) && parent.thenStatement === node
        && ts.isIdentifier(parent.expression) && parent.expression.text === '__METAPI_DEMO__') {
        gated = true;
        break;
      }
      node = parent;
    }
    expect(gated, 'import("./demo/...") 必须位于 if (__METAPI_DEMO__) { ... } 分支').toBe(true);
  });

  it('登录与会话模块不感知演示模式，正式登录流程保持原样', () => {
    for (const file of [
      'src/web/authSession.ts',
      'src/web/apiTransport.ts',
      'src/web/api.ts',
      'src/web/v2g/src/app/useAdminSession.ts',
      'src/web/v2g/src/app/AuthScreen.tsx',
    ]) {
      const source = readFileSync(resolve(repositoryRoot, file), 'utf8');
      expect(source, file).not.toMatch(/__METAPI_DEMO__|\bmsw\b|(?:^|[/'"])demo\/|DEMO_TOKEN|metapi-demo-session|import\.meta\.env\.MODE/);
    }
  });
});

describe('管理端 tRPC 与服务端依赖边界', () => {
  it('只有公共 API 创建 RPC 客户端，所有 HTTP link 通过会话传输读取正文', () => {
    const file = resolve(repositoryRoot, 'src/web/api.ts');
    const source = readFileSync(file, 'utf8');
    expect(source).toMatch(/import type \{ AppRouter \} from ['"]\.\.\/server\/trpc\/router\.js['"]/);
    const syntax = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
    let links = 0;
    function visit(node: ts.Node) {
      if (ts.isCallExpression(node) && node.expression.getText(syntax) === 'httpLink') {
        links++;
        const options = node.arguments[0];
        const transport = ts.isObjectLiteralExpression(options)
          && options.properties.find((field) => field.name?.getText(syntax) === 'fetch');
        expect(transport && transport.getText(syntax)).toMatch(/\bwithApiResponse\(/);
      }
      ts.forEachChild(node, visit);
    }
    visit(syntax);
    expect(links).toBeGreaterThan(0);
  });

  it('正式入口和演示模式的运行时依赖不含服务实现、数据库和 Effect', () => {
    const pending = [resolve(sourceRoot, 'main.tsx')];
    const visited = new Set<string>();
    const rpcClients = new Set<string>();
    while (pending.length) {
      const file = pending.pop()!;
      if (visited.has(file)) continue;
      visited.add(file);
      const name = relativeFile(file);
      expect(name).not.toMatch(/^src\/server\//);
      if (!/\.[cm]?[jt]sx?$/.test(file)) continue;
      for (const specifier of runtimeImports(readFileSync(file, 'utf8'), file)) {
        expect(specifier, name).not.toMatch(/^(?:@trpc\/server|fastify|@fastify|effect|@effect|drizzle-orm|better-sqlite3|mysql2|pg|@db|@services)(?:\/|$)/);
        if (/^@trpc\/client(?:\/|$)/.test(specifier)) rpcClients.add(name);
        const imported = resolveLocalImport(file, specifier);
        if (imported) pending.push(imported);
      }
    }
    expect([...rpcClients]).toEqual(['src/web/api.ts']);
  }, 15_000);
});
