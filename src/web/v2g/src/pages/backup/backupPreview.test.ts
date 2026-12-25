import { describe, expect, it } from 'vitest';
import { overwriteWarning, previewBackup } from './backupPreview';

const preview = (value: unknown) => previewBackup(JSON.stringify(value));
const accounts = {
  sites: [{}, {}],
  accounts: [{}, {}, {}],
  accountTokens: [{}],
  tokenRoutes: [{}, {}],
  routeChannels: [],
  downstreamApiKeys: [{}],
};
const settings = { settings: [{ key: 'workspaceName', value: '示例' }] };

describe('核对备份内容', () => {
  it.each([
    ['分段的备份', { timestamp: 1, accounts, preferences: settings }],
    ['写在最外层的备份', { timestamp: 1, ...accounts, ...settings }],
    ['更早版本多包一层的备份', { timestamp: 1, data: { accounts, preferences: settings } }],
  ])('%s：数出站点、连接、设置，并说明一起替换的内容', (_, value) => {
    expect(preview(value)).toMatchObject({
      root: value,
      sites: 2,
      accounts: 3,
      settings: 1,
      extras: ['2 条路由', '1 个令牌', '1 把下游密钥'],
      ignored: [],
    });
  });

  it('只有设置的备份没有站点和连接', () => {
    expect(preview({ timestamp: 1, preferences: settings })).toMatchObject({
      sites: null,
      accounts: null,
      settings: 1,
      extras: [],
    });
  });

  it('All API Hub 的账号和独立凭据都算连接，并列出不会导入的部分', () => {
    expect(
      preview({
        version: '2.0',
        timestamp: 1,
        accounts: { accounts: [{}, {}], bookmarks: [{}] },
        apiCredentialProfiles: { profiles: [{}] },
        tagStore: {},
      }),
    ).toMatchObject({ sites: null, accounts: 3, settings: null, ignored: ['书签', '标签'] });
  });

  it('读出导出时间；写法不对时留空', () => {
    const time = Date.UTC(2026, 0, 2);
    expect(preview({ timestamp: time, preferences: settings }).time).toBe('2026-01-02T00:00:00.000Z');
    expect(preview({ timestamp: '不是时间', preferences: settings }).time).toBe('');
  });

  it.each([
    ['不是 JSON', '{', '内容不是有效的 JSON'],
    ['演示环境的数据', '{"version":1,"timestamp":1}', '这是演示环境的数据'],
    ['没有时间', '{"accounts":{"sites":[]}}', '没有识别出备份内容'],
    ['没有认识的内容', '{"timestamp":1,"other":[]}', '没有识别出备份内容'],
    ['最外层不是对象', '[1]', '没有识别出备份内容'],
  ])('%s时说明原因', (_, text, message) => {
    expect(() => previewBackup(text)).toThrow(message);
  });

  it('覆盖说明区分整体替换和只覆盖设置，账号替换会提及密钥', () => {
    expect(overwriteWarning('preferences')).toContain('备份里的设置会覆盖');
    expect(overwriteWarning('all')).toContain('全部换成备份里的');
    expect(overwriteWarning('all')).toContain('密钥');
    expect(overwriteWarning('accounts')).toContain('密钥');
  });
});
