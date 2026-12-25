export type ServerDialect = 'mysql' | 'postgres';
export type Dialect = ServerDialect | 'sqlite';

export interface DatabaseAddress {
  host: string;
  port: string;
  user: string;
  password: string;
  database: string;
}

export const EMPTY_ADDRESS: DatabaseAddress = {
  host: '',
  port: '',
  user: '',
  password: '',
  database: '',
};

export const DEFAULT_PORTS: Record<ServerDialect, string> = { mysql: '3306', postgres: '5432' };

/** 把分开填写的几项拼成连接地址，密码里的特殊字符自动转义。主机或库名没填时返回空。 */
export function connectionOf(dialect: ServerDialect, address: DatabaseAddress): string {
  const host = address.host.trim();
  const database = address.database.trim();
  if (!host || !database) return '';
  // 直接写 IPv6 地址时要加方括号，否则和端口分不开。
  const name = host.includes(':') && !host.startsWith('[') ? `[${host}]` : host;
  const password = address.password && `:${encodeURIComponent(address.password)}`;
  const user = address.user.trim();
  const login = user || password ? `${encodeURIComponent(user)}${password}@` : '';
  const port = address.port.trim() || DEFAULT_PORTS[dialect];
  return `${dialect}://${login}${name}:${port}/${encodeURIComponent(database)}`;
}

function decode(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

/** 读懂一个完整的连接地址。不是 MySQL 或 PostgreSQL 的地址时返回 null。 */
export function readConnection(text: string): {
  dialect: ServerDialect;
  address: DatabaseAddress;
  ssl: boolean;
  /** 带有分开填写时放不下的参数。 */
  extra: boolean;
} | null {
  const matched = /^(mysql|postgres|postgresql):\/\//i.exec(text.trim());
  if (!matched) return null;
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return null;
  }
  const params = [...url.searchParams];
  return {
    dialect: matched[1]!.toLowerCase() === 'mysql' ? 'mysql' : 'postgres',
    address: {
      host: url.hostname,
      port: url.port,
      user: decode(url.username),
      password: decode(url.password),
      database: decode(url.pathname.replace(/^\//, '')),
    },
    ssl: params.some(
      ([key, value]) =>
        (key === 'ssl' && value !== 'false') || (key === 'sslmode' && value !== 'disable'),
    ),
    extra: params.some(([key]) => key !== 'ssl' && key !== 'sslmode'),
  };
}
