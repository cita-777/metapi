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

function createChildScope(node: ts.Node, scope: LexicalScope): LexicalScope | undefined {
  if (ts.isBlock(node) && !ts.isFunctionLike(node.parent)) {
    const nextScope = createScope(scope);
    registerBlockScopedDeclarations(node.statements, nextScope);
    return nextScope;
  }
  if (ts.isCatchClause(node) && node.variableDeclaration) {
    const nextScope = createScope(scope);
    for (const name of collectBindingNames(node.variableDeclaration.name)) nextScope.bindings.set(name, 'other');
    return nextScope;
  }
  if ((ts.isForStatement(node) || ts.isForInStatement(node) || ts.isForOfStatement(node))
    && node.initializer && ts.isVariableDeclarationList(node.initializer)
    && (node.initializer.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const | ts.NodeFlags.Using)) !== 0) {
    const nextScope = createScope(scope);
    for (const decl of node.initializer.declarations) registerVariableDeclaration(nextScope, decl);
    return nextScope;
  }
  return undefined;
}

function isSleepPromise(node: ts.NewExpression, scope: LexicalScope) {
  if (!isName(unwrap(node.expression), 'Promise') || lookupBinding(scope, 'Promise') !== undefined || !node.arguments?.length) return false;
  const executor = unwrap(node.arguments[0]);
  if (!isInlineFunction(executor)) return false;
  const resolve = executor.parameters[0]?.name;
  if (!resolve || !ts.isIdentifier(resolve)) return false;
  const resolveName = resolve.text;
  const paramScope = createScope(scope);
  if (ts.isFunctionExpression(executor) && executor.name) paramScope.bindings.set(executor.name.text, 'other');
  for (const param of executor.parameters) {
    for (const name of collectBindingNames(param.name)) paramScope.bindings.set(name, 'other');
  }
  const bodyScope = createScope(paramScope);
  registerVarAndFuncHoisted(executor.body, bodyScope);
  if (ts.isBlock(executor.body)) registerBlockScopedDeclarations(executor.body.statements, bodyScope);

  function isGlobalTimerCallee(callee: ts.Expression, currentScope: LexicalScope): boolean {
    if (isName(callee, 'setTimeout')) return lookupBinding(currentScope, 'setTimeout') === undefined;
    if ((ts.isPropertyAccessExpression(callee) || ts.isElementAccessExpression(callee)) && memberName(callee) === 'setTimeout') {
      const target = unwrap(callee.expression);
      return ts.isIdentifier(target)
        && (target.text === 'globalThis' || target.text === 'global' || target.text === 'window' || target.text === 'self')
        && lookupBinding(currentScope, target.text) === undefined;
    }
    return false;
  }
  function callsResolve(child: ts.Node): boolean {
    if (ts.isFunctionLike(child)) return false;
    if (ts.isCallExpression(child) && isName(unwrap(child.expression), resolveName)) return true;
    return ts.forEachChild(child, callsResolve) ?? false;
  }
  function schedulesResolve(child: ts.Node, currentScope: LexicalScope): boolean {
    if (ts.isFunctionLike(child)) return false;
    const childScope = createChildScope(child, currentScope) ?? currentScope;
    if (ts.isCallExpression(child) && child.arguments.length) {
      const callee = unwrap(child.expression);
      if (isGlobalTimerCallee(callee, childScope)) {
        const callback = unwrap(child.arguments[0]);
        if (isName(callback, resolveName)) return true;
        if (isInlineFunction(callback) && !callback.parameters.some(p => isName(p.name, resolveName))
          && callsResolve(callback.body)) return true;
      }
    }
    return ts.forEachChild(child, (grandchild) => schedulesResolve(grandchild, childScope)) ?? false;
  }
  return schedulesResolve(executor.body, bodyScope);
}

function isLiteral(node: ts.Node | undefined, name: string) {
  return !!node && ts.isStringLiteralLike(node) && node.text === name;
}

type BindingKind = 'timer-fn' | 'timer-ns' | 'renderer-ns' | 'other';
type LexicalScope = {
  parent?: LexicalScope;
  bindings: Map<string, BindingKind>;
};

function createScope(parent?: LexicalScope): LexicalScope {
  return { parent, bindings: new Map() };
}

function lookupBinding(scope: LexicalScope, name: string): BindingKind | undefined {
  let current: LexicalScope | undefined = scope;
  while (current) {
    const found = current.bindings.get(name);
    if (found !== undefined) return found;
    current = current.parent;
  }
  return undefined;
}

function collectBindingNames(pattern: ts.BindingName, out: string[] = []): string[] {
  if (ts.isIdentifier(pattern)) {
    out.push(pattern.text);
  } else if (ts.isObjectBindingPattern(pattern)) {
    for (const element of pattern.elements) {
      collectBindingNames(element.name, out);
    }
  } else if (ts.isArrayBindingPattern(pattern)) {
    for (const element of pattern.elements) {
      if (ts.isBindingElement(element)) {
        collectBindingNames(element.name, out);
      }
    }
  }
  return out;
}

function isTimersRequire(initializer: ts.Expression | undefined, scope: LexicalScope): boolean {
  if (!initializer) return false;
  const call = unwrap(initializer);
  return ts.isCallExpression(call)
    && isName(unwrap(call.expression), 'require')
    && lookupBinding(scope, 'require') === undefined
    && isLiteral(call.arguments[0], 'node:timers/promises');
}

function registerVariableDeclaration(scope: LexicalScope, decl: ts.VariableDeclaration, isVar = false) {
  if (isTimersRequire(decl.initializer, scope)) {
    if (ts.isIdentifier(decl.name)) {
      scope.bindings.set(decl.name.text, 'timer-ns');
      return;
    }
    if (ts.isObjectBindingPattern(decl.name)) {
      for (const element of decl.name.elements) {
        if (!ts.isIdentifier(element.name)) {
          for (const name of collectBindingNames(element.name)) scope.bindings.set(name, 'other');
          continue;
        }
        const prop = element.propertyName;
        const isSetTimeout = prop
          ? (isName(prop, 'setTimeout') || isLiteral(prop, 'setTimeout'))
          : element.name.text === 'setTimeout';
        scope.bindings.set(element.name.text, isSetTimeout ? 'timer-fn' : 'other');
      }
      return;
    }
  }
  for (const name of collectBindingNames(decl.name)) {
    if (isVar && !decl.initializer && scope.bindings.has(name)) continue;
    scope.bindings.set(name, 'other');
  }
}

function registerVarAndFuncHoisted(node: ts.Node, targetScope: LexicalScope) {
  if (ts.isFunctionLike(node) || ts.isClassDeclaration(node) || ts.isClassExpression(node)) return;
  if (ts.isVariableDeclarationList(node)) {
    const isVar = (node.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const | ts.NodeFlags.Using)) === 0;
    if (isVar) {
      for (const decl of node.declarations) {
        registerVariableDeclaration(targetScope, decl, true);
      }
    }
    return;
  }
  ts.forEachChild(node, (child) => {
    registerVarAndFuncHoisted(child, targetScope);
  });
}

function registerBlockScopedDeclarations(statements: readonly ts.Statement[], scope: LexicalScope) {
  for (const statement of statements) {
    if (ts.isVariableStatement(statement)) {
      const isLexical = (statement.declarationList.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const | ts.NodeFlags.Using)) !== 0;
      if (isLexical) {
        for (const decl of statement.declarationList.declarations) {
          registerVariableDeclaration(scope, decl);
        }
      }
    } else if ((ts.isClassDeclaration(statement) || ts.isFunctionDeclaration(statement)) && statement.name) {
      scope.bindings.set(statement.name.text, 'other');
    }
  }
}

function buildTopLevelScope(ast: ts.SourceFile): LexicalScope {
  const scope = createScope();
  for (const statement of ast.statements) {
    if (ts.isImportDeclaration(statement)) {
      const clause = statement.importClause;
      if (!clause || clause.isTypeOnly) continue;
      if (isLiteral(statement.moduleSpecifier, 'node:timers/promises')) {
        if (clause.name) scope.bindings.set(clause.name.text, 'timer-ns');
        const bindings = clause.namedBindings;
        if (bindings && ts.isNamespaceImport(bindings)) scope.bindings.set(bindings.name.text, 'timer-ns');
        if (bindings && ts.isNamedImports(bindings)) {
          for (const item of bindings.elements) {
            if (!item.isTypeOnly) {
              const isSetTimeout = (item.propertyName ?? item.name).text === 'setTimeout';
              scope.bindings.set(item.name.text, isSetTimeout ? 'timer-fn' : 'other');
            }
          }
        }
        continue;
      }
      if (rendererHelperBindings(statement)) {
        const bindings = clause.namedBindings;
        if (bindings && ts.isNamespaceImport(bindings)) {
          scope.bindings.set(bindings.name.text, 'renderer-ns');
        } else if (bindings && ts.isNamedImports(bindings)) {
          for (const item of bindings.elements) {
            if (!item.isTypeOnly) scope.bindings.set(item.name.text, 'other');
          }
        }
        continue;
      }
      if (clause.name) scope.bindings.set(clause.name.text, 'other');
      const bindings = clause.namedBindings;
      if (bindings && ts.isNamespaceImport(bindings)) scope.bindings.set(bindings.name.text, 'other');
      if (bindings && ts.isNamedImports(bindings)) {
        for (const item of bindings.elements) {
          if (!item.isTypeOnly) scope.bindings.set(item.name.text, 'other');
        }
      }
    } else if (ts.isVariableStatement(statement)) {
      const isVar = (statement.declarationList.flags & (ts.NodeFlags.Let | ts.NodeFlags.Const | ts.NodeFlags.Using)) === 0;
      for (const decl of statement.declarationList.declarations) {
        registerVariableDeclaration(scope, decl, isVar);
      }
    } else if ((ts.isFunctionDeclaration(statement) || ts.isClassDeclaration(statement)) && statement.name) {
      scope.bindings.set(statement.name.text, 'other');
    } else {
      registerVarAndFuncHoisted(statement, scope);
    }
  }
  return scope;
}

function isTimerAwait(awaited: ts.Expression, scope: LexicalScope): boolean {
  const call = unwrap(awaited);
  if (!ts.isCallExpression(call)) return false;
  const target = unwrap(call.expression);
  if (ts.isIdentifier(target)) return lookupBinding(scope, target.text) === 'timer-fn';
  return (ts.isPropertyAccessExpression(target) || ts.isElementAccessExpression(target))
    && memberName(target) === 'setTimeout'
    && ts.isIdentifier(target.expression)
    && lookupBinding(scope, target.expression.text) === 'timer-ns';
}

function rendererHelperBindings(node: ts.Node) {
  if (!ts.isImportDeclaration(node) || !ts.isStringLiteralLike(node.moduleSpecifier)
    || !/(?:^|\/)test-utils\/renderer(?:\.js)?$/.test(node.moduleSpecifier.text)
    || node.importClause?.isTypeOnly) return undefined;
  return node.importClause?.namedBindings;
}

function importsRenderer(node: ts.Node, scope: LexicalScope) {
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
    return ts.isIdentifier(target) && lookupBinding(scope, target.text) === 'renderer-ns';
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
  const topScope = buildTopLevelScope(ast);
  const matches: DriftMatch[] = [];
  function report(node: ts.Node, ruleId: string, message: string) {
    const offset = node.getStart(ast);
    const { line } = ast.getLineAndCharacterOfPosition(offset);
    const end = ast.text.indexOf('\n', offset);
    const excerpt = ast.text.slice(ast.getPositionOfLineAndCharacter(line, 0), end === -1 ? undefined : end);
    matches.push({ ruleId, file, line: line + 1, message, excerpt: excerpt.trim() });
  }
  function visit(node: ts.Node, scope: LexicalScope) {
    let nextScope = scope;
    if (ts.isFunctionLike(node)) {
      const paramScope = createScope(scope);
      if ((ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node)) && node.name) {
        paramScope.bindings.set(node.name.text, 'other');
      }
      for (const param of node.parameters) {
        for (const name of collectBindingNames(param.name)) paramScope.bindings.set(name, 'other');
      }
      const bodyScope = createScope(paramScope);
      if ('body' in node && node.body) {
        registerVarAndFuncHoisted(node.body, bodyScope);
        if (ts.isBlock(node.body)) {
          registerBlockScopedDeclarations(node.body.statements, bodyScope);
        }
      }
      if (web && importsRenderer(node, paramScope)) {
        report(node, 'web-test-no-react-test-renderer', '请使用 @testing-library/react 和 jsdom');
      }
      ts.forEachChild(node, (child) => visit(child, 'body' in node && child === node.body ? bodyScope : paramScope));
      return;
    } else {
      nextScope = createChildScope(node, scope) ?? scope;
    }

    if ((ts.isNewExpression(node) && isSleepPromise(node, nextScope)) || (ts.isAwaitExpression(node) && isTimerAwait(node.expression, nextScope))) {
      report(node, 'test-no-fixed-sleep', '请改用 fake timers、vi.waitFor 或等待事件');
    }
    if (web && ts.isCallExpression(node) && isStyleAssertion(node)) {
      report(node, 'web-test-no-style-assertion', '请断言用户可见的内容或行为');
    }
    if (web && importsRenderer(node, nextScope)) {
      report(node, 'web-test-no-react-test-renderer', '请使用 @testing-library/react 和 jsdom');
    }
    ts.forEachChild(node, (child) => visit(child, nextScope));
  }
  visit(ast, topScope);
  return matches;
}
