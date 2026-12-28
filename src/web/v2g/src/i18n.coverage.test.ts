import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { sharedMessages } from '../../i18n';
import { messages, translateText } from './i18n';

const sourceRoot = fileURLToPath(new URL('.', import.meta.url));
const repositoryRoot = resolve(sourceRoot, '../../../..');
const HAN = /[\u3400-\u9fff]/;
/** 词条自身和只在演示、测试里出现的数据不属于界面文案。 */
const IGNORED_FILE = /(?:translations|enumTranslations|serverTranslations|i18n|i18n\.supplement)\.tsx?$|\/(?:demo|testing)\//;

/** 含中文但不会作为界面文案显示的字面量。 */
const NOT_COPY = new Set<string>([
  // 常见问题的锚点。
  'q-登录失败-提示令牌无效',
  // 用来识别服务端返回的原因。
  '冷却',
  '账号状态=',
  '账号状态=expired',
]);

/** 占位符只看位置，不看变量名：源码模板和词条用各自的名字。 */
const normalize = (text: string) => {
  let index = 0;
  return text.replace(/\{\w+\}/g, () => `{${index++}}`).replace(/\s+/g, ' ').trim();
};

function resolveImport(importer: string, specifier: string): string | undefined {
  if (!specifier.startsWith('.') && !specifier.startsWith('@/')) return undefined;
  const base = (specifier.startsWith('@/') ? resolve(sourceRoot, specifier.slice(2)) : resolve(dirname(importer), specifier));
  const stem = base.replace(/\.js$/, '');
  return [base, `${stem}.ts`, `${stem}.tsx`, resolve(stem, 'index.ts'), resolve(stem, 'index.tsx')]
    .find((file) => /\.tsx?$/.test(file) && existsSync(file) && statSync(file).isFile());
}

/** 从入口沿 import 收集中文文案，值是第一次出现的位置。 */
function collectCopy(entry: string): Map<string, string> {
  const copy = new Map<string, string>();
  const seen = new Set<string>();
  const queue = [entry];
  for (let file = queue.pop(); file; file = queue.pop()) {
    if (seen.has(file)) continue;
    seen.add(file);
    const source = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
    const current = file;
    const add = (raw: string, node: ts.Node) => {
      const text = normalize(raw);
      if (!HAN.test(text) || IGNORED_FILE.test(current) || copy.has(text)) return;
      copy.set(text, `${relative(repositoryRoot, current)}:${source.getLineAndCharacterOfPosition(node.getStart()).line + 1}`);
    };
    const visit = (node: ts.Node) => {
      const specifier = ts.isImportDeclaration(node) || ts.isExportDeclaration(node)
        ? node.moduleSpecifier
        : ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword ? node.arguments[0] : undefined;
      if (specifier && ts.isStringLiteralLike(specifier)) {
        const target = resolveImport(current, specifier.text);
        if (target) queue.push(target);
      }
      if (ts.isStringLiteralLike(node) || ts.isJsxText(node)) add(node.text, node);
      else if (ts.isTemplateExpression(node)) add(node.head.text + node.templateSpans.map((span) => `{x}${span.literal.text}`).join(''), node);
      ts.forEachChild(node, visit);
    };
    visit(source);
  }
  return copy;
}

describe('英文词条覆盖', () => {
  it('余额失败提示和部分完成事件有完整英文', () => {
    expect(translateText('连接已保存，余额刷新失败（HTTP 429），请稍后再试', 'en'))
      .toMatch(/connection saved.*balance refresh failed.*HTTP 429.*try again later/i);
    expect(translateText('初始化连接 #42 部分完成', 'en')).toMatch(/connection #42.*partially completed/i);
  });

  it('未完成的授权和令牌初始化在英文提示中保留恢复步骤', () => {
    expect(translateText('OAuth 会话已失效。OAuth 授权未完成，连接 #42 已保留换新后的凭据并停用。请到连接列表启用该连接并刷新模型，无需重新创建', 'en'))
      .toMatch(/expired.*connection #42.*disabled.*enable.*refresh.*models/i);
    expect(translateText('连接已保存，但默认令牌未保存。拿到可用 Key 后，请刷新此连接的令牌和模型，无需重新创建\n连接已保存，余额刷新失败（未知错误）', 'en'))
      .toMatch(/usable key.*refresh.*tokens and models.*\n.*balance refresh failed/i);
  });

  const copy = collectCopy(resolve(sourceRoot, 'main.tsx'));
  const entries = Object.entries({ ...messages, ...sharedMessages });
  const known = new Set(entries.map(([source]) => normalize(source)));

  it('界面里的每条中文都有整句英文，不靠短语拼接', () => {
    expect(copy.size).toBeGreaterThan(1000);
    const missing = [...copy].filter(([text]) => !known.has(text) && !NOT_COPY.has(text)).map(([text, at]) => `${at} ${text}`);
    expect(missing, '在 translations.ts 里补上这些文案的英文').toEqual([]);
  });

  it('V2g 词条的英文不含汉字，也没有丢掉变量', () => {
    const names = (text: string) => [...new Set([...text.matchAll(/\{(\w+)(?:\|[^}]*)?\}/g)].map((match) => match[1]))].sort();
    const broken = Object.entries(messages)
      .filter(([source, target]) => HAN.test(target) || names(source).join() !== names(target).join())
      .map(([source]) => source);
    expect(broken).toEqual([]);
  });

  it('拼在一起的几句文案逐段翻译', () => {
    expect(translateText('令牌同步已完成，新增 3 个，跳过 1 个连接', 'en')).toBe('Token sync completed, 3 added, 1 connection skipped');
    expect(translateText('还有 3 条路由、1 把下游密钥', 'en')).toBe('Also includes 3 routes, 1 downstream key');
    expect(translateText('权重 2  并发 3  代理', 'en')).toBe('Weight 2  Concurrency 3  Proxy');
  });

  it('服务端给的原因原样保留，前后的界面文案照常翻译', () => {
    expect(translateText('上游拒绝。详情未知。保留草稿后可重试。', 'en')).toBe('上游拒绝. 详情未知. Keep the draft to try again.');
    expect(translateText('路由 5 已保存部分配置；上游拒绝。保留草稿后可重试。', 'en')).toBe('Route 5 was partly saved; 上游拒绝. Keep the draft to try again.');
    expect(translateText('当前部署方式不能在应用内升级：目录没有持久化。请挂载，再重启。请按', 'en')).toMatch(/^This deployment can't be upgraded in the app: 目录没有持久化.*\. Follow the$/);
  });

  it('用户起的名称原样保留', () => {
    expect(translateText('删除路由 甲乙丙', 'en')).toContain('甲乙丙');
    expect(translateText('甲乙丙\n使用单独的代理', 'en')).toBe('甲乙丙\nUses its own proxy');
  });

  it('带变量的整句按变量位置填值，并区分单复数', () => {
    expect(translateText('删除所选的 1 条路由？', 'en')).toBe('Delete 1 selected route?');
    expect(translateText('删除所选的 12 条路由？', 'en')).toBe('Delete 12 selected routes?');
  });
});
