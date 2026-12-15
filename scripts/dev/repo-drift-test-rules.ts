import ts from 'typescript';
import type { DriftMatch } from './repo-drift-debt.js';

function unwrap(node: ts.Expression): ts.Expression {
  while (ts.isParenthesizedExpression(node) || ts.isAsExpression(node) || ts.isNonNullExpression(node)
    || ts.isTypeAssertionExpression(node) || ts.isSatisfiesExpression(node)) node = node.expression;
  return node;
}

function isName(node: ts.Node, name: string) {
  return ts.isIdentifier(node) && node.text === name;
}

function memberName(node: ts.Node) {
  if (ts.isPropertyAccessExpression(node)) return node.name.text;
  if (ts.isElementAccessExpression(node) && ts.isStringLiteralLike(node.argumentExpression)) {
    return node.argumentExpression.text;
  }
  return undefined;
}

function isInlineFunction(node: ts.Node): node is ts.ArrowFunction | ts.FunctionExpression {
  return ts.isArrowFunction(node) || ts.isFunctionExpression(node);
}

function isSleepPromise(node: ts.NewExpression) {
  if (!isName(unwrap(node.expression), 'Promise') || !node.arguments?.length) return false;
  const executor = unwrap(node.arguments[0]);
  if (!isInlineFunction(executor)) return false;
  const resolve = executor.parameters[0]?.name;
  if (!resolve || !ts.isIdentifier(resolve)) return false;
  const resolveName = resolve.text;

  function callsResolve(child: ts.Node): boolean {
    if (ts.isFunctionLike(child)) return false;
    if (ts.isCallExpression(child) && isName(unwrap(child.expression), resolveName)) return true;
    return ts.forEachChild(child, callsResolve) ?? false;
  }
  function schedulesResolve(child: ts.Node): boolean {
    if (ts.isFunctionLike(child)) return false;
    if (ts.isCallExpression(child) && child.arguments.length) {
      const callee = unwrap(child.expression);
      if (isName(callee, 'setTimeout') || memberName(callee) === 'setTimeout') {
        const callback = unwrap(child.arguments[0]);
        if (isName(callback, resolveName)) return true;
        if (isInlineFunction(callback) && !callback.parameters.some(p => isName(p.name, resolveName))
          && callsResolve(callback.body)) return true;
      }
    }
    return ts.forEachChild(child, schedulesResolve) ?? false;
  }
  return schedulesResolve(executor.body);
}

function isLiteral(node: ts.Node | undefined, name: string) {
  return !!node && ts.isStringLiteralLike(node) && node.text === name;
}

function timerImports(ast: ts.SourceFile) {
  const names = new Set<string>();
  const namespaces = new Set<string>();
  for (const statement of ast.statements) {
    if (ts.isVariableStatement(statement)) {
      for (const { name, initializer } of statement.declarationList.declarations) {
        if (!initializer || !ts.isCallExpression(initializer) || !isName(initializer.expression, 'require')
          || !isLiteral(initializer.arguments[0], 'node:timers/promises')) continue;
        if (ts.isIdentifier(name)) namespaces.add(name.text);
        if (ts.isObjectBindingPattern(name)) {
          for (const item of name.elements) {
            if (isName(item.propertyName ?? item.name, 'setTimeout') && ts.isIdentifier(item.name)) names.add(item.name.text);
          }
        }
      }
    }
    if (!ts.isImportDeclaration(statement) || !isLiteral(statement.moduleSpecifier, 'node:timers/promises')) continue;
    const clause = statement.importClause;
    if (!clause || clause.isTypeOnly) continue;
    if (clause.name) namespaces.add(clause.name.text);
    const bindings = clause.namedBindings;
    if (bindings && ts.isNamespaceImport(bindings)) namespaces.add(bindings.name.text);
    if (bindings && ts.isNamedImports(bindings)) {
      for (const item of bindings.elements) {
        if (!item.isTypeOnly && (item.propertyName ?? item.name).text === 'setTimeout') names.add(item.name.text);
      }
    }
  }
  return (awaited: ts.Expression) => {
    const call = unwrap(awaited);
    if (!ts.isCallExpression(call)) return false;
    const target = unwrap(call.expression);
    if (ts.isIdentifier(target)) return names.has(target.text);
    return (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target))
      && memberName(target) === 'setTimeout' && ts.isIdentifier(target.expression) && namespaces.has(target.expression.text);
  };
}

function rendererHelperBindings(node: ts.Node) {
  if (!ts.isImportDeclaration(node) || !ts.isStringLiteralLike(node.moduleSpecifier)
    || !/(?:^|\/)test-utils\/renderer(?:\.js)?$/.test(node.moduleSpecifier.text)
    || node.importClause?.isTypeOnly) return undefined;
  return node.importClause?.namedBindings;
}

function importsRenderer(node: ts.Node, ast: ts.SourceFile) {
  const renderer = 'react-test-renderer';
  if (ts.isImportDeclaration(node)) {
    if (isLiteral(node.moduleSpecifier, renderer)) return true;
    const bindings = rendererHelperBindings(node);
    return bindings && ts.isNamedImports(bindings) && bindings.elements.some(
      item => !item.isTypeOnly && (item.propertyName ?? item.name).text === 'renderWithAct',
    );
  }
  if ((ts.isPropertyAccessExpression(node) || ts.isElementAccessExpression(node)) && memberName(node) === 'renderWithAct') {
    const target = unwrap(node.expression);
    return ast.statements.some(statement => {
      const bindings = rendererHelperBindings(statement);
      return bindings && ts.isNamespaceImport(bindings) && isName(target, bindings.name.text);
    });
  }
  if (ts.isExternalModuleReference(node)) return isLiteral(node.expression, renderer);
  if (!ts.isCallExpression(node) || !isLiteral(node.arguments[0], renderer)) return false;
  const target = unwrap(node.expression);
  return target.kind === ts.SyntaxKind.ImportKeyword || isName(target, 'require')
    || (ts.isPropertyAccessExpression(target) && isName(target.expression, 'vi') && target.name.text === 'mock');
}

const styleKeys = new Set(['className', 'classList', 'style']);

function referencesStyle(node: ts.Node): boolean {
  if (ts.isIdentifier(node) && styleKeys.has(node.text)) return true;
  if (ts.isElementAccessExpression(node) && styleKeys.has(memberName(node) ?? '')) return true;
  if (ts.isPropertyAssignment(node) && ts.isStringLiteralLike(node.name) && styleKeys.has(node.name.text)) return true;
  if (ts.isCallExpression(node)) {
    const name = memberName(node.expression);
    if (isName(node.expression, 'getComputedStyle') || name === 'getComputedStyle') return true;
    if (name === 'getAttribute' && isLiteral(node.arguments[0], 'style')) return true;
  }
  return ts.forEachChild(node, referencesStyle) ?? false;
}

function isStyleAssertion(call: ts.CallExpression) {
  if (!isName(call.expression, 'expect')) return false;
  if (call.arguments.some(referencesStyle)) return true;
  // 仅沿 expect() 的接收者向外走，不能把同一行其他调用里的样式访问算进来。
  let current: ts.Expression = call;
  while (current.parent) {
    const parent: ts.Node = current.parent;
    if (ts.isCallExpression(parent) && parent.expression === current) {
      const name = memberName(current);
      if (name === 'toHaveClass' || name === 'toHaveStyle' || parent.arguments.some(referencesStyle)) return true;
      const key = parent.arguments[0];
      if (key && ts.isStringLiteralLike(key)) {
        if (name === 'toHaveProperty' && styleKeys.has(key.text.split('.')[0])) return true;
        if (name === 'toHaveAttribute' && (key.text === 'style' || key.text === 'class')) return true;
      }
    } else if (!(ts.isPropertyAccessExpression(parent) || ts.isElementAccessExpression(parent)
      || ts.isParenthesizedExpression(parent) || ts.isNonNullExpression(parent)) || parent.expression !== current) {
      break;
    }
    current = parent;
  }
  return false;
}

export function checkTestRules(ast: ts.SourceFile): DriftMatch[] {
  const file = ast.fileName;
  const web = file.startsWith('src/web/');
  const isTimer = timerImports(ast);
  const matches: DriftMatch[] = [];
  function report(node: ts.Node, ruleId: string, message: string) {
    const offset = node.getStart(ast);
    const { line } = ast.getLineAndCharacterOfPosition(offset);
    const end = ast.text.indexOf('\n', offset);
    const excerpt = ast.text.slice(ast.getPositionOfLineAndCharacter(line, 0), end === -1 ? undefined : end);
    matches.push({ ruleId, file, line: line + 1, message, excerpt: excerpt.trim() });
  }
  function visit(node: ts.Node) {
    if ((ts.isNewExpression(node) && isSleepPromise(node)) || (ts.isAwaitExpression(node) && isTimer(node.expression))) {
      report(node, 'test-no-fixed-sleep', '请改用 fake timers、vi.waitFor 或等待事件');
    }
    if (web && ts.isCallExpression(node) && isStyleAssertion(node)) {
      report(node, 'web-test-no-style-assertion', '请断言用户可见的内容或行为');
    }
    if (web && importsRenderer(node, ast)) {
      report(node, 'web-test-no-react-test-renderer', '请使用 @testing-library/react 和 jsdom');
    }
    ts.forEachChild(node, visit);
  }
  visit(ast);
  return matches;
}
