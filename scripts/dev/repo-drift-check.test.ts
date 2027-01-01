import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative } from 'node:path';
import { expect, it, onTestFinished } from 'vitest';
import { runRepoDriftCheck } from './repo-drift-check.js';

function scan(files: Record<string, string>) {
  const root = mkdtempSync(join(tmpdir(), 'metapi-boundaries-'));
  onTestFinished(() => rmSync(root, { recursive: true, force: true }));
  for (const [name, source] of Object.entries(files)) {
    const path = join(root, name);
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, source);
  }
  return runRepoDriftCheck(relative(process.cwd(), root)).map(({ file, line }) => file + ':' + line).sort();
}

it('定位跨层依赖，包括多行导入、再导出和动态导入', () => {
  expect(scan({
    'src/server/transformers/a.ts': "export { a } from '../../routes/a.js';",
    'src/server/transformers/b.ts': "const x = import('../services/oauth/service.js')",
    'src/server/proxy-core/c.ts': "import {\n  a\n} from '../routes/proxy/a.js';",
    'src/server/routes/proxy/chat.ts': "import '../../transformers/a.js';",
    'src/server/trpc/operations.ts': "import 'node:fs/promises';",
    'src/desktop/main.ts': "import '../../test/fixtures/mock-release/client.js';",
  })).toEqual([
    'src/desktop/main.ts:1', 'src/server/proxy-core/c.ts:3', 'src/server/routes/proxy/chat.ts:1',
    'src/server/transformers/a.ts:1', 'src/server/transformers/b.ts:1', 'src/server/trpc/operations.ts:1',
  ]);
});

it('检查方言、事件时间、代理记账、响应读取和异步锁', () => {
  expect(scan({
    'src/server/services/a.ts': [
      'db.insert(schema.events).values({ id, createdAt });',
      'db.insert(events).values({ createdAt: null });',
      'db.insert(events).values(row);',
      'db.insert(schema.sites).values(row).returning();',
      'const id = result.lastInsertRowid;',
    ].join('\n'),
    'src/server/proxy-core/surfaces/b.ts': 'await response.text()',
    'src/server/routes/proxy/embeddings.ts': 'await insertProxyLog(log);',
    'scripts/runtime/runtime-state-async.mjs': 'Atomics\n  .wait(view, 0, 0);\nexecFileSync("node");',
  })).toEqual([
    'scripts/runtime/runtime-state-async.mjs:1', 'scripts/runtime/runtime-state-async.mjs:3',
    'src/server/proxy-core/surfaces/b.ts:1',
    'src/server/routes/proxy/embeddings.ts:1', 'src/server/services/a.ts:2', 'src/server/services/a.ts:3',
    'src/server/services/a.ts:4', 'src/server/services/a.ts:5',
  ]);
});

it('允许测试夹具、数据库适配、注释与无关的同名代码', () => {
  expect(scan({
    'src/server/db/sqlite.ts': 'return row.lastInsertRowid;',
    'src/server/example.test.ts': 'db.insert(schema.events).values({}).returning();',
    'src/server/test-fixtures/seed.ts': 'db.insert(schema.events).values({});',
    'src/server/generated/db.ts': 'query.returning();',
    'src/server/transformers/a.ts': "// import 'fastify'\nclass Clock { sleep() {} }",
    'src/server/proxy-core/surfaces/b.ts': "const example = 'await response.text()';",
    'scripts/runtime/runtime-state-async.mjs': 'Atomics.waitAsync(view, 0, 0); lock.wait();',
  })).toEqual([]);
});

it('事件写入忽略类型标注和括号，仍拒绝空时间和无法确认的行', () => {
  const file = 'src/server/services/events.ts';
  expect(scan({
    [file]: [
      'db.insert(events).values(({ createdAt } as const) satisfies EventRow);',
      'db.insert(events).values({ createdAt: (undefined) });',
      'db.insert(events).values({ createdAt: null! });',
      'db.insert(events).values({ createdAt: `` });',
      'db.insert(events).values(row satisfies EventRow);',
    ].join('\n'),
  })).toEqual([2, 3, 4, 5].map(line => file + ':' + line));
});
