import { mkdirSync, readdirSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import ts from 'typescript';
import { describe, expect, it } from 'vitest';
import { createTempDir } from '../../src/server/test-fixtures/tempDir.js';
import { IMPLICIT_ANY_DIAGNOSTIC_CODES, runTypeRatchet } from './type-ratchet.js';

const one = 'export function f(x) { return x; }';
const two = 'export function f(x, y) { return [x, y]; }';

function fixture(counts: Record<string, number>, options = {}) {
  const root = createTempDir('metapi-p13-');
  const baseline = join(root, 'scripts/dev/type-baseline.json');
  mkdirSync(join(root, 'scripts/dev'), { recursive: true });
  writeFileSync(baseline, JSON.stringify({ noImplicitAny: counts }));
  function source(file: string, text: string) {
    writeFileSync(join(root, file), text);
  }
  source('tsconfig.server.json', JSON.stringify({
    compilerOptions: {
      strict: true, noImplicitAny: false, skipLibCheck: true, types: [], lib: ['ES5'], ...options,
    },
    include: ['*.ts'],
  }));
  source('keep.ts', 'export {};');
  return {
    root, source,
    check: (write = false) => runTypeRatchet({ root, write }),
    read: () => readFileSync(baseline, 'utf8'),
  };
}

describe('服务端 noImplicitAny 基线', () => {
  it('计数相等时通过，不重写基线', () => {
    const { source, read, check } = fixture({ 'a.ts': 1 });
    source('a.ts', one);
    const before = read();
    expect(check().ok).toBe(true);
    expect(check(true).ok).toBe(true);
    expect(read()).toBe(before);
  });

  it('超额时显示插入在旧诊断之前的新错误和位置', () => {
    const { source, check } = fixture({ 'a.ts': 1 });
    source('a.ts', 'export function g(added) {}\n' + one);
    const result = check();
    expect(result.ok).toBe(false);
    expect(result.output).toContain('a.ts: 1 → 2');
    expect(result.output).toContain("a.ts(1,19): error TS7006: Parameter 'added'");
  });

  it('新文件从零开始，--write 不会新建条目', () => {
    const { source, check, read } = fixture({});
    source('new.ts', one);
    expect(check().output).toContain('new.ts: 0 → 1');
    expect(check(true).ok).toBe(false);
    expect(JSON.parse(read())).toEqual({});
  });

  it('计数降低时要求收紧，写入后通过', () => {
    const { source, check, read } = fixture({ 'a.ts': 2 });
    source('a.ts', one);
    const result = check();
    expect(result.ok).toBe(false);
    expect(result.output).toContain('--write');
    expect(check(true).ok).toBe(true);
    expect(JSON.parse(read())).toEqual({ noImplicitAny: { 'a.ts': 1 } });
    expect(check().ok).toBe(true);
  });

  it('同一批变更只收紧下降项，保留超额失败，按路径排序并删除归零项', () => {
    const { source, check, read } = fixture({ 'z.ts': 2, 'b.ts': 1, 'a.ts': 1 });
    source('a.ts', two);
    source('b.ts', 'export const b = 1;');
    source('z.ts', one);
    source('new.ts', one);
    const result = check(true);
    expect(result.ok).toBe(false);
    expect(result.output).toContain('a.ts: 1 → 2');
    expect(result.output).toContain('new.ts: 0 → 1');
    expect(read()).toBe(JSON.stringify({ noImplicitAny: { 'a.ts': 1, 'z.ts': 1 } }, null, 2) + '\n');
  });

  it('删除最后一个有诊断的文件后移除选项，提示开启编译检查', () => {
    const { root, source, check, read } = fixture({ 'a.ts': 1 });
    source('a.ts', one);
    unlinkSync(join(root, 'a.ts'));
    expect(check()).toMatchObject({ ok: false, output: expect.stringContaining('a.ts: 1 → 0') });
    expect(check(true)).toMatchObject({ ok: true, output: expect.stringContaining('tsconfig.server.json') });
    expect(JSON.parse(read())).toEqual({});
    expect(check().ok).toBe(true);
  });

  it('普通错误和其他 7xxx 诊断直接失败，禁止写入', () => {
    const { source, check, read } = fixture({ 'a.ts': 2 }, { noImplicitReturns: true });
    source('a.ts', 'const n: number = "bad";\nfunction f(x) { if (x) return 1; }');
    const before = read();
    const result = check(true);
    expect(result.ok).toBe(false);
    expect(result.output).toContain('a.ts(1,7): error TS2322');
    expect(result.output).toContain('TS7030');
    expect(read()).toBe(before);
  });

  it('开启推断后才暴露的属性错误也不能抵扣隐式 any 基线', () => {
    const { source, check } = fixture({ 'a.ts': 1 });
    source('a.ts', 'let value; value = 1; value.trim();');
    expect(check()).toMatchObject({ ok: false, output: expect.stringContaining('TS2339') });
  });

  it('开启选项后不再用基线豁免隐式 any', () => {
    const { source, check } = fixture({ 'a.ts': 1 }, { noImplicitAny: true });
    source('a.ts', one);
    expect(check(true)).toMatchObject({ ok: false, output: expect.stringContaining('TS7006') });
  });

  it('在 noImplicitAny 关闭时先运行磁盘配置检查，阻止 TS2345 漏过且不写基线', () => {
    const { source, check, read } = fixture({ 'a.ts': 1 });
    source('a.ts', 'export {}; const xs = []; xs.push(1);');
    const before = read();
    expect(check()).toMatchObject({ ok: false, output: expect.stringContaining('TS2345') });
    expect(check(true)).toMatchObject({ ok: false, output: expect.stringContaining('TS2345') });
    expect(read()).toBe(before);
  });

  it('原子写入基线后不残留临时文件', () => {
    const { root, source, check, read } = fixture({ 'a.ts': 2 });
    source('a.ts', one);
    expect(check(true).ok).toBe(true);
    expect(JSON.parse(read())).toEqual({ noImplicitAny: { 'a.ts': 1 } });
    const leftover = readdirSync(join(root, 'scripts/dev')).filter((name) => name.includes('.tmp'));
    expect(leftover).toEqual([]);
  });
});

// 与生产检查分开，在小项目中逐一验证编译器开关，避免按消息文本或整个 7xxx 范围分类。
it('白名单与当前 TypeScript 在样例中仅打开 noImplicitAny 才产生的主错误码一致', () => {
  const { root, source } = fixture({});
  source('raw.js', 'export const x = 1;');
  source('core.tsx', `
    import { x } from './raw.js';
    export function sample(a, {b}, ...rest) { return [a,b,rest] }
    interface I { field; method(); (); new(); }
    function F(): void {}
    new F();
    const list = [];
    function use() { return list }
    var v = v;
    function recur() { return (() => recur())() }
    declare const key: string;
    const obj = {p:1};
    obj[key];
    [1][key];
    globalThis.unknownField;
    declare const m: Map<string, string>;
    m[key];
    type M = { [K in 'a'] };
    type G = (string) => void;
    function* gen() { const value = yield 1; return value }
    declare class C { get q(); set p(value); }
    declare const c: C;
    c.p = c.q;
    const element = <div/>;
  `);
  source('wide.ts', `
    const g = function () { return null };
    const o = { p: null };
    function* named() { yield null }
    const anon = function* () { yield null };
  `);
  source('doc.js', `
    /** @type {function(string)} */
    let fn;
    /**
     * @overload
     * @param {number} value
     */
    /** @param {number} value */
    function foo(value) { return value; }
    foo(3);
  `);

  function codes(noImplicitAny: boolean) {
    const result = new Set<number>();
    for (const js of [false, true]) {
      const files = js ? ['doc.js'] : ['core.tsx', 'wide.ts'];
      const program = ts.createProgram(files.map((file) => join(root, file)), {
        noImplicitAny, noEmit: true, skipLibCheck: true, types: [], lib: ['lib.es2015.d.ts'],
        target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.Preserve, strictNullChecks: false,
        allowJs: js, checkJs: js,
      });
      for (const diagnostic of ts.getPreEmitDiagnostics(program)) result.add(diagnostic.code);
    }
    return result;
  }
  const off = codes(false);
  const on = codes(true);
  expect(off.has(7014)).toBe(true);
  expect(on.has(7014)).toBe(true);
  expect([...on].filter((code) => !off.has(code)).sort()).toEqual([...IMPLICIT_ANY_DIAGNOSTIC_CODES]);
});
