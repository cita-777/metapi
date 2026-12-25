import { describe, expect, it } from 'vitest';
import { EMPTY_ADDRESS, connectionOf, readConnection } from './databaseTarget';

const address = (value: Partial<typeof EMPTY_ADDRESS>) => ({
  ...EMPTY_ADDRESS,
  host: 'db.example.test',
  database: 'metapi',
  ...value,
});

describe('数据库地址', () => {
  it.each([
    ['密码里的特殊字符会转义', 'postgres', { user: 'app', password: 'p@ss/word#1' }, 'postgres://app:p%40ss%2Fword%231@db.example.test:5432/metapi'],
    ['没填端口用默认端口', 'mysql', { user: 'app' }, 'mysql://app@db.example.test:3306/metapi'],
    ['IPv6 地址加方括号', 'postgres', { host: '::1', port: '6000' }, 'postgres://[::1]:6000/metapi'],
    ['没有主机', 'postgres', { host: ' ' }, ''],
    ['没有库名', 'postgres', { database: '' }, ''],
  ] as const)('%s', (_, dialect, value, expected) => {
    expect(connectionOf(dialect, address(value))).toBe(expected);
  });

  it('拼出来的地址能原样读回来', () => {
    const value = address({ port: '6000', user: 'app user', password: 'p@ss:w/ord%' });
    expect(readConnection(connectionOf('mysql', value))).toEqual({
      dialect: 'mysql',
      address: value,
      ssl: false,
      extra: false,
    });
  });

  it.each([
    ['postgresql://a:b@db.example.test/x?sslmode=require', { dialect: 'postgres', ssl: true, extra: false }],
    ['postgres://a:b@db.example.test/x?sslmode=disable', { dialect: 'postgres', ssl: false, extra: false }],
    ['mysql://a:b@db.example.test/x?charset=utf8mb4', { dialect: 'mysql', ssl: false, extra: true }],
  ])('从 %s 读出类型和参数', (text, expected) => {
    expect(readConnection(text)).toMatchObject(expected);
  });

  it.each(['db.example.test', '/app/data/hub.db', 'https://db.example.test', 'mysql://'])(
    '%s 不是数据库连接地址',
    (text) => {
      expect(readConnection(text)?.address.host ?? '').toBe('');
    },
  );
});
