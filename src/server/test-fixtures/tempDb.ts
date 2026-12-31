import { randomUUID } from 'node:crypto';
import { mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { FastifyInstance, FastifyPluginAsync } from 'fastify';
import { afterAll, assert, beforeAll } from 'vitest';

// 作为测试文件的第一个导入，确保静态依赖读取 config 时已经使用本套件的目录。
const previous = { DATA_DIR: process.env.DATA_DIR, DB_TYPE: process.env.DB_TYPE, DB_URL: process.env.DB_URL };
export const dataDir = join(tmpdir(), `metapi-test-db-${randomUUID()}`);
Object.assign(process.env, { DATA_DIR: dataDir, DB_TYPE: 'sqlite', DB_URL: '' });

// 只收集用例时不分配目录；实际运行时独占创建，清理时只删除创建成功的目录。
let created = false;
beforeAll(() => {
  mkdirSync(dataDir, { mode: 0o700 });
  created = true;
});

let database: typeof import('../db/index.js') | undefined;
const apps: FastifyInstance[] = [];

export async function openTestDb() {
  database = await import('../db/index.js');
  return database;
}

export async function migrateTestDb() {
  await import('../db/migrate.js');
  return openTestDb();
}

// 仅用于前置数据必须存在的场景。验证删除或查询未命中时仍直接使用 get()。
export async function getRequiredRow<T>(query: { get(): Promise<T | undefined> }): Promise<T> {
  const row = await query.get();
  assert.isDefined(row, '测试查询没有返回预期的行');
  return row;
}

export function parseStoredJson(raw: string | null): unknown {
  assert(typeof raw === 'string', '期望数据库中已保存 JSON 文本');
  return JSON.parse(raw);
}

export async function createRouteApp(...plugins: FastifyPluginAsync[]) {
  const { default: Fastify } = await import('fastify');
  const app = Fastify();
  apps.push(app);
  for (const plugin of plugins) await app.register(plugin);
  return app;
}

afterAll(async () => {
  try {
    try {
      await Promise.all(apps.map((app) => app.close()));
    } finally {
      await database?.closeDbConnections();
    }
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    if (created) rmSync(dataDir, { recursive: true, force: true });
  }
});
