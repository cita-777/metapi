import { expect, it } from 'vitest';
import { resolveConnectionLabel, resolveLogConnectionLabel } from './connectionLabel';

it('现存 API Key 连接没有 username 时，使用管理接口的显示名且保持用户文本', () => {
  expect(resolveLogConnectionLabel({ accountId: 89, username: null }, [{ id: 89, displayName: '自定义连接 · API Key', username: null }]))
    .toEqual({ label: '自定义连接 · API Key', translate: false });
});
it('区分已删除、尚未加载、历史名称和未关联', () => {
  const log = { accountId: 89, username: null };
  expect(resolveLogConnectionLabel(log, [])).toEqual({ label: '历史账号 #89', translate: true });
  expect(resolveLogConnectionLabel(log, undefined)).toEqual({ label: '连接 #89', translate: true });
  expect(resolveLogConnectionLabel({ ...log, username: '原账号名' }, [])).toEqual({ label: '原账号名', translate: false });
  expect(resolveLogConnectionLabel({ accountId: null, username: null }, [])).toEqual({ label: '未关联', translate: true });
});

it('只翻译与当前 ID 精确匹配的系统回退名', () => {
  expect(resolveLogConnectionLabel({ accountId: 89, username: null }, [{ id: 89, displayName: '连接 #89' }]))
    .toEqual({ label: '连接 #89', translate: true });
  for (const name of ['连接 #90', '连接 #89 备份', ' 连接 #89', '我的连接', 'Connection #89']) {
    expect(resolveConnectionLabel({ id: 89, displayName: name })).toEqual({ label: name, translate: false });
  }
});
