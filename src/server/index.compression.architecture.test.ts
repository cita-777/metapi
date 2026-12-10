import { readFileSync } from 'node:fs';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';

describe('server compression registration boundary', () => {
  it('installs compression on the root before any plugins or fallback are registered', () => {
    const source = readFileSync(new URL('./index.ts', import.meta.url), 'utf8');
    const ast = ts.createSourceFile('index.ts', source, ts.ScriptTarget.Latest, true);
    const rootStatements = ast.statements.map((statement) => statement.getText(ast));
    const hook = rootStatements.findIndex((statement) => /^app\.addHook\('onSend', responseCompressionHook\)/.test(statement));
    expect(hook).toBeGreaterThan(-1);
    const firstPlugin = rootStatements.findIndex((statement) => /^(?:await )?app\.register\(/.test(statement));
    expect(hook).toBeLessThan(firstPlugin);
    expect(source).toContain("from './middleware/responseCompression.js'");
    expect(source.indexOf("app.addHook('onSend', responseCompressionHook)")).toBeLessThan(source.indexOf('app.setNotFoundHandler('));
  });

  it('keeps zlib and stream ownership in middleware and never compresses synchronously', () => {
    const source = readFileSync(new URL('./middleware/responseCompression.ts', import.meta.url), 'utf8');
    expect(source).not.toMatch(/\b(?:gzipSync|brotliCompressSync|deflateSync)\b/);
    expect(source).not.toMatch(/from ['"].*(?:routes\/|proxy-core\/)/);
  });
});
