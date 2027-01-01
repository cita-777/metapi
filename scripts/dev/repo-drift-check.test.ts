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
    'src/server/middleware/responseCompression.ts': "import '../proxy-core/api.js';",
    'src/server/routes/proxy/chat.ts': "import '../../transformers/a.js';",
    'src/server/trpc/operations.ts': "import 'node:fs/promises';",
    'src/desktop/main.ts': "import '../../test/fixtures/mock-release/client.js';",
  })).toEqual([
    'src/desktop/main.ts:1', 'src/server/middleware/responseCompression.ts:1',
    'src/server/proxy-core/c.ts:3', 'src/server/routes/proxy/chat.ts:1',
    'src/server/transformers/a.ts:1', 'src/server/transformers/b.ts:1', 'src/server/trpc/operations.ts:1',
  ]);
});

it('只报告实际使用的尾斜杠正则，允许注释和示例文本', () => {
  expect(scan({
    'src/shared/url.js': String.raw`// /\/+$/
const example = "/\/+$/"`,
    'src/web/value.ts': String.raw`url.replace(/\/+$/g, '')`,
  })).toEqual(['src/web/value.ts:1']);
});

it('检查方言、代理记账、响应读取和异步锁', () => {
  expect(scan({
    'src/server/services/a.ts': [
      'db.insert(schema.sites).values(row).returning();',
      'const id = result.lastInsertRowid;',
    ].join('\n'),
    'src/server/proxy-core/surfaces/b.ts': 'await response.text()',
    'src/server/routes/proxy/embeddings.ts': 'await insertProxyLog(log);',
    'scripts/runtime/runtime-state-async.mjs': 'Atomics\n  .wait(view, 0, 0);\nexecFileSync("node");',
  })).toEqual([
    'scripts/runtime/runtime-state-async.mjs:1', 'scripts/runtime/runtime-state-async.mjs:3',
    'src/server/proxy-core/surfaces/b.ts:1',
    'src/server/routes/proxy/embeddings.ts:1', 'src/server/services/a.ts:1', 'src/server/services/a.ts:2',
  ]);
});

it('允许测试夹具、数据库适配、注释与无关的同名代码', () => {
  expect(scan({
    'src/server/db/sqlite.ts': 'return row.lastInsertRowid;',
    'src/server/example.test.ts': 'db.insert(schema.events).values({}).returning();',
    'src/server/test-fixtures/seed.ts': 'db.insert(schema.events).values({}).returning();',
    'src/server/generated/db.ts': 'query.returning();',
    'src/server/transformers/a.ts': "// import 'fastify'\nclass Clock { sleep() {} }",
    'src/server/proxy-core/surfaces/b.ts': "const example = 'await response.text()';",
    'scripts/runtime/runtime-state-async.mjs': 'Atomics.waitAsync(view, 0, 0); lock.wait();',
  })).toEqual([]);
});
