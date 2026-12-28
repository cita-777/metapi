import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import mysql from 'mysql2/promise';
import pg from 'pg';
import { describe, expect, it, vi } from 'vitest';
import { isRecord } from '../shared/values.js';
import { createTempDir } from '../test-fixtures/tempDir.js';
import { withConfig } from '../test-fixtures/withConfig.js';
import { isCurrentDatabase } from './runtimeDatabaseIdentity.js';

// 只构造驱动配置，不连接数据库。两个驱动对保留字符的解码不同。
async function driverDatabase(dialect: 'postgres' | 'mysql', uri: string) {
  if (dialect === 'postgres') return new pg.Client({ connectionString: uri }).database;
  const pool = mysql.createPool({ uri });
  try {
    const { config } = pool.pool;
    if (!('connectionConfig' in config) || !isRecord(config.connectionConfig)) throw new Error('无法读取 mysql2 连接配置');
    return config.connectionConfig.database;
  } finally { await pool.end(); }
}

describe.each(['postgres', 'mysql'] as const)('%s 运行库身份', (dialect) => {
  const port = dialect === 'postgres' ? 5432 : 3306;
  it.each([
    ['metapi', '%6Detapi'],
    ['%6detapi', 'm%65tapi'],
    ['%6Detapi', '%256Detapi'],
    ['metapi', '%6DetaPI'],
    ['测试', '%e6%b5%8b%e8%af%95'],
    ['a%2Fb', 'a/b'],
    ['a%2Fb', 'a%252Fb'],
    ['a%2Bb', 'a+b'],
    ['a%20b', 'a+b'],
    ['my %6Detapi', 'my%20%256Detapi'],
    ['my %6Detapi', 'my%20metapi'],
  ])('按驱动只解码一次，区分 %s 和 %s', async (raw, encoded) => {
    const active = `${dialect}://app@localhost:${port}/${raw}`;
    const target = `${dialect}://other@localhost:${port}/${encoded}`;
    const same = await driverDatabase(dialect, active) === await driverDatabase(dialect, target);
    withConfig({ dbType: dialect, dbUrl: active });
    expect(isCurrentDatabase(dialect, target)).toBe(same);
    withConfig({ dbUrl: target });
    expect(isCurrentDatabase(dialect, active)).toBe(same);
  });

  it('同名库仍按实际主机和端口区分', () => {
    withConfig({ dbType: dialect, dbUrl: `${dialect}://app@localhost:${port}/metapi` });
    expect(isCurrentDatabase(dialect, `${dialect}://app@localhost:${port + 1}/%6Detapi`)).toBe(false);
    expect(isCurrentDatabase(dialect, `${dialect}://app@other:${port}/%6Detapi`)).toBe(false);
    expect(isCurrentDatabase(dialect, `${dialect}://app@localhost:${port}/%6Detapi?port=1234`)).toBe(dialect === 'mysql');
  });
});

it('PostgreSQL 启用 TLS 时沿用连接选项对裸空格的 URL 序列化', () => {
  withConfig({ dbType: 'postgres', dbUrl: 'postgres://app@localhost/my %6Detapi', dbSsl: true });
  expect(isCurrentDatabase('postgres', 'postgres://app@localhost/my%20metapi')).toBe(true);
  expect(isCurrentDatabase('postgres', 'postgres://app@localhost/my %6Detapi', false)).toBe(false);
});

it('MySQL 使用同一个 socket 时忽略 TCP 地址，仍区分其他 socket', () => {
  withConfig({ dbType: 'mysql', dbUrl: 'mysql://app@localhost/metapi?socketPath=/tmp/mysql.sock' });
  expect(isCurrentDatabase('mysql', 'mysql://other/%6Detapi?socketPath=%22%2Ftmp%2Fmysql.sock%22')).toBe(true);
  expect(isCurrentDatabase('mysql', 'mysql://localhost/metapi?socketPath=/tmp/other.sock')).toBe(false);
});

it('MySQL 按实际文件识别 socket 的相对路径和符号链接，仍区分库名及抽象地址', () => {
  const root = createTempDir('metapi-mysql-');
  const dir = join(root, 'real');
  const alias = join(root, 'alias');
  mkdirSync(dir);
  symlinkSync(dir, alias, 'junction');
  const socket = join(dir, 'mysql.sock');
  writeFileSync(socket, '');
  writeFileSync(join(dir, 'other.sock'), '');
  const uri = (path: string, db = 'metapi') => `mysql://localhost/${db}?socketPath=${encodeURIComponent(path)}`;
  withConfig({ dbType: 'mysql', dbUrl: uri(socket) });
  expect(isCurrentDatabase('mysql', uri(relative(process.cwd(), socket)))).toBe(true);
  expect(isCurrentDatabase('mysql', uri(`${dir}/./mysql.sock`))).toBe(true);
  expect(isCurrentDatabase('mysql', uri(`${dir}/missing/../mysql.sock`))).toBe(true);
  expect(isCurrentDatabase('mysql', uri(JSON.stringify(join(alias, 'mysql.sock'))))).toBe(true);
  expect(isCurrentDatabase('mysql', uri(socket, 'other'))).toBe(false);
  expect(isCurrentDatabase('mysql', uri(join(dir, 'other.sock')))).toBe(false);
  withConfig({ dbUrl: uri('\0run/mysql.sock') });
  expect(isCurrentDatabase('mysql', uri('\0run/./mysql.sock'))).toBe(false);
});

it('PostgreSQL 缺省库名取环境中的原文，保留字面百分号', () => {
  vi.stubEnv('PGDATABASE', '%6Detapi');
  try {
    withConfig({ dbType: 'postgres', dbUrl: 'postgres://app@localhost/' });
    expect(isCurrentDatabase('postgres', 'postgresql://app@localhost/%256Detapi')).toBe(true);
    expect(isCurrentDatabase('postgres', 'postgresql://app@localhost/%6Detapi')).toBe(false);
  } finally { vi.unstubAllEnvs(); }
});
