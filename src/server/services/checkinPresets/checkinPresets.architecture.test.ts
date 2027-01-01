import { existsSync, readFileSync } from 'node:fs';
import ts from 'typescript';
import { expect, it } from 'vitest';

it('签到匹配只依赖纯解析模块，探测和执行只经共享传输层访问上游', () => {
  const roots = ['./', '../../shared/', '../../../shared/'].map(path => new URL(path, import.meta.url).href);
  const pure = new Set([new URL('./catalogue.js', import.meta.url).href]);

  function check(file: URL, role: 'client' | 'pure' = 'pure') {
    const source = readFileSync(file, 'utf8');
    const imports = ts.preProcessFile(source, true, true).importedFiles.map(({ fileName }) => fileName);
    if (role === 'client') expect(imports, file.pathname).toContain('./transport.js');
    for (const name of imports) {
      if (role === 'client' && name === './transport.js') continue;
      expect(name, file.pathname).toMatch(/^\.\.?\//);
      const target = new URL(name, file);
      expect(roots, file.pathname).toContain(new URL('.', target).href);
      pure.add(target.href);
    }

    function forbidden(node: ts.Node): string | undefined {
      if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
        const callee = node.expression;
        const name = ts.isPropertyAccessExpression(callee) ? callee.name
          : ts.isElementAccessExpression(callee) ? callee.argumentExpression : callee;
        if (ts.isIdentifier(name) || ts.isStringLiteralLike(name)) {
          if (/^(?:fetch|WebSocket|EventSource)$/.test(name.text)) return name.text;
          if (role === 'pure' && name.text === 'requestPreset') return name.text;
        }
      }
      return ts.forEachChild(node, forbidden);
    }
    const syntax = ts.createSourceFile(file.pathname, source, ts.ScriptTarget.Latest);
    expect(forbidden(syntax), file.pathname).toBeUndefined();
  }

  check(new URL('./detection.ts', import.meta.url), 'client');
  check(new URL('./engine.ts', import.meta.url), 'client');
  // 按实际依赖遍历，Set 同时处理循环引用和重复导入。
  for (const path of pure) {
    const file = new URL(path);
    check(existsSync(file) ? file : new URL(path.replace(/\.js$/, '.ts')));
  }
});
