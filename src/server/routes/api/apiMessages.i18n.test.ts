import { readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { sharedMessages } from '../../../web/i18n.js';
import { messages } from '../../../web/v2g/src/i18n.js';
import { serverTranslations } from '../../../web/serverTranslations.js';

const apiRoot = fileURLToPath(new URL('.', import.meta.url));
const repositoryRoot = resolve(apiRoot, '../../../..');
const HAN = /[\u3400-\u9fff]/;

/**
 * 确需保留英文的管理接口响应文案允许清单（键为 `相对路径::归一化文案`，值为保留理由）。
 * 前端界面或协议边界依赖这些原文字符串，改动时需同步更新调用方。
 */
const ALLOWED_ENGLISH_API_MESSAGES: Readonly<Record<string, string>> = {
  'src/server/routes/api/monitor.ts::Missing or invalid monitor session':
    'src/web/v2g/src/pages/monitors/LdohFrame.tsx 通过 iframe 响应正文正则匹配此文案判断监控会话失效',
  'src/server/routes/api/monitor.ts::LDOH cookie not configured':
    'src/web/v2g/src/pages/monitors/LdohFrame.tsx 通过 iframe 响应正文正则匹配此文案提示配置 LDOH Cookie',
};

/** 占位符只看位置，不看表达式写法：与 src/web/v2g/src/i18n.coverage.test.ts 保持一致。 */
function normalize(text: string): string {
  let index = 0;
  return text.replace(/\{\w+\}/g, () => `{${index++}}`).replace(/\s+/g, ' ').trim();
}

function walkApiRouteFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...walkApiRouteFiles(fullPath));
    } else if (entry.name.endsWith('.ts') && !/\.(?:test|spec)\.ts$/.test(entry.name)) {
      files.push(fullPath);
    }
  }
  return files.sort();
}

function unwrapExpression(expr: ts.Expression): ts.Expression {
  let current = expr;
  while (
    ts.isParenthesizedExpression(current)
    || ts.isAsExpression(current)
    || ts.isNonNullExpression(current)
    || ts.isTypeAssertionExpression(current)
    || ts.isSatisfiesExpression(current)
  ) {
    current = current.expression;
  }
  return current;
}

type ExtractedLiteral = {
  text: string;
  node: ts.Node;
};

function extractStringsFromExpression(
  expr: ts.Expression | undefined,
  bindings: Map<string, ts.Expression[]>,
  visited = new Set<string>(),
): ExtractedLiteral[] {
  if (!expr) return [];
  const current = unwrapExpression(expr);
  if (ts.isStringLiteralLike(current)) {
    return [{ text: current.text, node: current }];
  }
  if (ts.isTemplateExpression(current)) {
    const text = current.head.text + current.templateSpans.map((span) => `{x}${span.literal.text}`).join('');
    return [{ text, node: current }];
  }
  if (ts.isConditionalExpression(current)) {
    return [
      ...extractStringsFromExpression(current.whenTrue, bindings, visited),
      ...extractStringsFromExpression(current.whenFalse, bindings, visited),
    ];
  }
  if (ts.isBinaryExpression(current)) {
    const op = current.operatorToken.kind;
    if (op === ts.SyntaxKind.BarBarToken || op === ts.SyntaxKind.QuestionQuestionToken) {
      return [
        ...extractStringsFromExpression(current.left, bindings, visited),
        ...extractStringsFromExpression(current.right, bindings, visited),
      ];
    }
    if (op === ts.SyntaxKind.AmpersandAmpersandToken) {
      return extractStringsFromExpression(current.right, bindings, visited);
    }
  }
  if (ts.isIdentifier(current) && bindings.has(current.text) && !visited.has(current.text)) {
    const nextVisited = new Set(visited);
    nextVisited.add(current.text);
    const out: ExtractedLiteral[] = [];
    for (const initializer of bindings.get(current.text) ?? []) {
      out.push(...extractStringsFromExpression(initializer, bindings, nextVisited));
    }
    return out;
  }
  return [];
}

function isInsideLoggerOrConsoleCall(node: ts.Node, sourceFile: ts.SourceFile): boolean {
  let current: ts.Node | undefined = node.parent;
  while (current) {
    if (ts.isCallExpression(current) && ts.isPropertyAccessExpression(current.expression)) {
      const receiver = current.expression.expression.getText(sourceFile);
      if (receiver === 'console' || receiver === 'logger' || receiver.endsWith('.log') || receiver.endsWith('Logger')) {
        return true;
      }
    }
    current = current.parent;
  }
  return false;
}

function hasStaticText(normalized: string): boolean {
  const staticOnly = normalized.replace(/\{\d+\}/g, '').replace(/[\s:：,，;；@\-—()（）[\]/.!?]+/g, '');
  return staticOnly.length > 0;
}

type CollectedMessage = {
  file: string;
  line: number;
  field: 'message' | 'error' | 'send';
  text: string;
};

function collectApiResponseMessages(): CollectedMessage[] {
  const collected: CollectedMessage[] = [];
  // 管理端迁到 tRPC 后，HTTP 响应体里的文案改由领域服务生成。
  const services = resolve(apiRoot, '../../services');
  const diagnostics = walkApiRouteFiles(services).filter((path) =>
    /new (?:AdminOperationError|ResourceIdentityError|OpenRouterKeyRefreshError|KeyAdminError)\(/.test(readFileSync(path, 'utf8')));
  const routes = [...walkApiRouteFiles(apiRoot), ...walkApiRouteFiles(resolve(apiRoot, '../../trpc'))];
  for (const fullPath of [...routes, ...diagnostics]) {
    const relFile = relative(repositoryRoot, fullPath).replaceAll('\\', '/');
    const sourceFile = ts.createSourceFile(
      fullPath,
      readFileSync(fullPath, 'utf8'),
      ts.ScriptTarget.Latest,
      true,
      ts.ScriptKind.TS,
    );

    const bindings = new Map<string, ts.Expression[]>();
    const collectBindings = (node: ts.Node) => {
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) {
        const list = bindings.get(node.name.text) ?? [];
        list.push(node.initializer);
        bindings.set(node.name.text, list);
      } else if (
        ts.isBinaryExpression(node)
        && node.operatorToken.kind === ts.SyntaxKind.EqualsToken
        && ts.isIdentifier(node.left)
      ) {
        const list = bindings.get(node.left.text) ?? [];
        list.push(node.right);
        bindings.set(node.left.text, list);
      }
      ts.forEachChild(node, collectBindings);
    };
    collectBindings(sourceFile);

    const record = (items: ExtractedLiteral[], field: 'message' | 'error' | 'send') => {
      for (const item of items) {
        const text = normalize(item.text);
        if (!text || !hasStaticText(text)) continue;
        const line = sourceFile.getLineAndCharacterOfPosition(item.node.getStart(sourceFile)).line + 1;
        collected.push({ file: relFile, line, field, text });
      }
    };

    const visit = (node: ts.Node) => {
      if (!isInsideLoggerOrConsoleCall(node, sourceFile)) {
        if (ts.isNewExpression(node) && ts.isIdentifier(node.expression) && node.arguments) {
          const name = node.expression.text;
          if (name === 'AdminDiagnostic') record(extractStringsFromExpression(node.arguments[0], bindings), 'error');
          if (['AdminOperationError', 'ResourceIdentityError', 'OpenRouterKeyRefreshError'].includes(name)) {
            record(extractStringsFromExpression(node.arguments[1], bindings), 'error');
          }
        } else if (relFile === 'src/server/services/keyAdminAccess.ts' && ts.isArrayLiteralExpression(node)
          && node.elements.length === 2 && ts.isNumericLiteral(node.elements[0])) {
          record(extractStringsFromExpression(node.elements[1], bindings), 'error');
        } else if (relFile === 'src/server/services/downstreamApiKeyAdminService.ts' && ts.isReturnStatement(node)
          && node.expression && ts.isTemplateExpression(node.expression)) {
          record(extractStringsFromExpression(node.expression, bindings), 'error');
        } else if (ts.isPropertyAssignment(node)) {
          const propName = ts.isIdentifier(node.name)
            ? node.name.text
            : ts.isStringLiteralLike(node.name) ? node.name.text : undefined;
          if (propName === 'message' || propName === 'error') {
            record(extractStringsFromExpression(node.initializer, bindings), propName);
          }
        } else if (ts.isShorthandPropertyAssignment(node)) {
          const propName = node.name.text;
          if (propName === 'message' || propName === 'error') {
            record(extractStringsFromExpression(node.name, bindings), propName);
          }
        } else if (
          ts.isCallExpression(node)
          && ts.isPropertyAccessExpression(node.expression)
          && node.expression.name.text === 'send'
          && node.arguments.length > 0
        ) {
          const arg = unwrapExpression(node.arguments[0]);
          if (!ts.isObjectLiteralExpression(arg)) {
            record(extractStringsFromExpression(arg, bindings), 'send');
          }
        }
      }
      ts.forEachChild(node, visit);
    };
    visit(sourceFile);
  }
  return collected;
}

describe('管理接口响应文案中文化与 V2g 词条覆盖', () => {
  const apiMessages = collectApiResponseMessages();
  const knownTranslations = new Set(
    Object.keys({ ...sharedMessages, ...messages, ...serverTranslations }).map((key) => normalize(key)),
  );

  it('管理接口的响应与领域错误文案必须包含中文（允许清单除外）', () => {
    expect(apiMessages.length).toBeGreaterThan(150);

    const nonChinese: string[] = [];
    const seenAllowed = new Set<string>();
    for (const item of apiMessages) {
      if (HAN.test(item.text)) continue;
      const allowKey = `${item.file}::${item.text}`;
      if (allowKey in ALLOWED_ENGLISH_API_MESSAGES) {
        seenAllowed.add(allowKey);
        continue;
      }
      nonChinese.push(`${item.file}:${item.line} [${item.field}] ${JSON.stringify(item.text)}`);
    }

    expect(nonChinese, '请将管理接口返回的英文提示改为中文，或说明理由后加入允许清单').toEqual([]);
    expect([...seenAllowed].sort()).toEqual(Object.keys(ALLOWED_ENGLISH_API_MESSAGES).sort());
  });

  it('管理接口的响应与领域错误中的中文提示都在 V2g 词条中有英文翻译', () => {
    const missing = new Map<string, string>();
    for (const item of apiMessages) {
      if (!HAN.test(item.text)) continue;
      if (!knownTranslations.has(item.text) && !missing.has(item.text)) {
        missing.set(item.text, `${item.file}:${item.line}`);
      }
    }

    expect(
      [...missing.entries()].map(([text, at]) => `${at} ${text}`),
      '请在 src/web/serverTranslations.ts 补齐这些服务端中文提示的英文词条',
    ).toEqual([]);
  });

  it('serverTranslations 中的英文词条不含汉字且占位符与中文键一致', () => {
    const placeholders = (text: string) => [...new Set([...text.matchAll(/\{(\w+)(?:\|[^}]*)?\}/g)].map((m) => m[1]))].sort().join(',');
    const broken = Object.entries(serverTranslations)
      .filter(([source, target]) => !target.trim() || HAN.test(target) || placeholders(source) !== placeholders(target))
      .map(([source]) => source);

    expect(broken).toEqual([]);
  });
});
