import { expect, it } from 'vitest';
import { connectionNamer, failedConnections } from './connectionNames';

const nameOf = connectionNamer([
  { id: 1, displayName: '主力', username: 'user-1' },
  { id: 2, displayName: '', username: 'user-2' },
]);

it('连接写它的名称，没有读到时写用户名，再没有就写编号', () => {
  expect([nameOf(1, '旧用户名'), nameOf(2), nameOf(9, 'user-9'), nameOf(9)]).toEqual(['主力', 'user-2', 'user-9', '连接 #9']);
});

it('没起过名的连接按编号写，跟着界面语言；用户起的名称不翻译', () => {
  const english = connectionNamer(
    [
      { id: 3, displayName: '连接 #3', username: null },
      { id: 4, displayName: '主力', username: null },
    ],
    (text) => text.replace('连接', 'Connection').replace('主力', 'Main'),
  );
  expect([english(3), english(4), english(5)]).toEqual(['Connection #3', '主力', 'Connection #5']);
});

it('只列没做成的连接，服务器没给原因时用备用的话', () => {
  const rows = [
    { accountId: 1, status: 'synced' },
    { accountId: 2, status: 'failed', message: '登录已过期' },
    { accountId: 1, status: 'failed', errorMessage: '站点没有响应', message: '同步失败' },
    { accountId: 9, status: 'failed', errorMessage: null },
  ];
  expect(failedConnections(rows, nameOf, '没有同步到令牌')).toEqual([
    { name: 'user-2', message: '登录已过期' },
    { name: '主力', message: '站点没有响应' },
    { name: '连接 #9', message: '没有同步到令牌' },
  ]);
});
