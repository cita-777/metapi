import { readFileSync } from 'node:fs';
import type mysql from 'mysql2/promise';
import type pg from 'pg';
import { parseIntoClientConfig } from 'pg-connection-string';
import { config } from '../config.js';
import { parseRecordOrEmpty } from '../shared/values.js';

function databaseUrl(connectionString: string): URL {
  try {
    return new URL(connectionString);
  } catch {
    // URL 抛出的异常可能携带含密码的原始输入。
    throw new Error('数据库连接串无效');
  }
}

function verifiedTlsOptions() {
  if (!config.dbSslCaPath) return { rejectUnauthorized: true };
  let ca: string;
  try {
    ca = readFileSync(config.dbSslCaPath, 'utf8');
  } catch {
    throw new Error('无法读取 DB_SSL_CA_PATH 指定的数据库 CA 证书');
  }
  if (!ca.trim()) throw new Error('DB_SSL_CA_PATH 指定的数据库 CA 证书为空');
  return { rejectUnauthorized: true, ca };
}

export function buildMysqlConnectionOptions(uri: string, sslEnabled?: boolean): mysql.ConnectionOptions {
  if (!sslEnabled) return { uri };
  // mysql2 不会合并 URI 和显式 ssl 对象，且需要单独启用主机名校验。
  const ssl = parseRecordOrEmpty(databaseUrl(uri).searchParams.get('ssl'));
  return { uri, ssl: { ...ssl, ...verifiedTlsOptions(), verifyIdentity: true } };
}

export function buildPostgresConnectionOptions(connectionString: string, sslEnabled?: boolean): pg.ClientConfig {
  if (!sslEnabled) return { connectionString };
  const url = databaseUrl(connectionString);
  const params = url.searchParams;
  const tls = verifiedTlsOptions();
  // pg 再次解析连接串时会整体替换 ssl。沿用驱动的证书文件解析，校验策略由这里统一指定。
  params.delete('ssl');
  params.delete('sslmode');
  if (tls.ca) params.delete('sslrootcert');
  const { ssl, sslnegotiation } = parseIntoClientConfig(url.href);
  for (const key of ['sslcert', 'sslkey', 'sslrootcert', 'sslnegotiation']) params.delete(key);

  return {
    connectionString: url.href,
    ...(sslnegotiation ? { sslnegotiation } : {}),
    ssl: { ...(typeof ssl === 'object' ? ssl : {}), ...tls },
  };
}
