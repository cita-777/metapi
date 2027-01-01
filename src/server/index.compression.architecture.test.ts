import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { expect, it } from 'vitest';

function isReferencedName(node: ts.StringLiteralLike) {
  const { parent } = node;
  if (ts.isElementAccessExpression(parent)) return parent.argumentExpression === node;
  if (ts.isComputedPropertyName(parent)) return ts.isBindingElement(parent.parent);
  return (ts.isImportSpecifier(parent) || ts.isBindingElement(parent)) && parent.propertyName === node;
}

function findSyncCompression(node: ts.Node): string | undefined {
  if (ts.isIdentifier(node) || (ts.isStringLiteralLike(node) && isReferencedName(node))) {
    if (/^(?:gzipSync|brotliCompressSync|deflateSync)$/.test(node.text)) return node.text;
  }
  return ts.forEachChild(node, findSyncCompression);
}

it('响应压缩保持异步，且不依赖路由或代理核心', () => {
  const source = readFileSync(new URL('./middleware/responseCompression.ts', import.meta.url), 'utf8');
  const imports = ts.preProcessFile(source).importedFiles.map(({ fileName }) => fileName);
  expect(imports.filter(path => /(?:^|[/@])(?:routes|proxy-core)\//.test(path))).toEqual([]);
  const ast = ts.createSourceFile('responseCompression.ts', source, ts.ScriptTarget.Latest, true);
  expect(findSyncCompression(ast)).toBeUndefined();
});
