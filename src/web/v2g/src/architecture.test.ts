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
    expect(logs).toContain('<FilterBar');
    expect(logs).toContain('<DateTimePicker');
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
