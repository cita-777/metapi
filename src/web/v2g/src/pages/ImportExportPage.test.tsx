// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import type { ImportResult } from '../../../domain/operationsContracts';
import ImportExportPage from './ImportExportPage';

setupPageTests();

const IMPORT = 'POST /api/settings/backup/import';
const WEBDAV = 'GET /api/settings/backup/webdav';
const SAVE_WEBDAV = 'PUT /api/settings/backup/webdav';
const config = {
  enabled: false,
  fileUrl: '',
  username: '',
  hasPassword: false,
  passwordMasked: '',
  exportType: 'all',
  autoSyncEnabled: false,
  autoSyncCron: '0 3 * * *',
};
const configured = {
  ...config,
  enabled: true,
  fileUrl: 'https://dav.example.test/metapi.json',
  username: 'demo',
  hasPassword: true,
  passwordMasked: 'ab****yz',
  autoSyncEnabled: true,
};
const webdav = (value = config, state: object = {}) => ({
  success: true,
  config: value,
  state: { lastSyncAt: null, lastError: null, ...state },
});

const payload = {
  version: '2.1',
  timestamp: 1767312000000,
  accounts: { sites: [{}], accounts: [{}, {}], accountTokens: [], tokenRoutes: [{}], routeChannels: [] },
  preferences: { settings: [{ key: 'workspaceName', value: '示例' }] },
};
const settingsOnly = { version: '2.1', timestamp: 123, preferences: { settings: [] } };
const result = (change: Partial<ImportResult> = {}): ImportResult => ({
  success: true,
  allImported: true,
  outcome: 'complete',
  message: '导入完成',
  committedSections: ['accounts', 'preferences'],
  sectionResults: { accounts: 'committed', preferences: 'committed' },
  application: { state: 'applied', pendingFields: [], appliedFields: [], restartRequired: false },
  ...change,
});

const panel = () => within(screen.getByRole('region', { name: '导入备份' }));
/** `text` 决定文件内容什么时候读出来。 */
function backupFile(name: string, text: () => Promise<string>, size = 100): File {
  const file = new File([], name, { type: 'application/json' });
  Object.defineProperties(file, { size: { value: size }, text: { value: text } });
  return file;
}
const choose = (file: File) =>
  fireEvent.change(panel().getByLabelText('选择备份文件', { selector: 'input' }), {
    target: { files: [file] },
  });
const chooseBackup = async (value: unknown, name = 'backup.json') => {
  choose(backupFile(name, async () => JSON.stringify(value)));
  await panel().findByRole('button', { name: '导入' });
};
const submit = async () => {
  fireEvent.click(panel().getByRole('button', { name: '导入' }));
  const dialog = await screen.findByRole('dialog', { name: '导入并覆盖现有内容？' });
  fireEvent.click(within(dialog).getByRole('button', { name: '导入并覆盖' }));
};
const start = async () => {
  renderPage(<ImportExportPage />);
  await screen.findByText('WebDAV 备份');
};

beforeEach(() => server.on({ [WEBDAV]: webdav() }));

describe('选择备份', () => {
  it('先核对里面有什么，确认后原样提交', async () => {
    server.on({ [IMPORT]: result() });
    await start();
    await chooseBackup(payload, 'metapi-all.json');
    expect(panel().getByText('metapi-all.json')).toBeTruthy();
    expect(panel().getByText(/^导出于/)).toBeTruthy();
    expect(panel().getByText('连接').nextElementSibling?.textContent).toBe('2');
    expect(panel().getByText('还有 1 条路由')).toBeTruthy();
    expect(server.writes()).toEqual([]);
    await submit();
    expect(await screen.findByText('导入完成')).toBeTruthy();
    expect(server.requests(IMPORT)[0]!.body).toEqual({ data: payload });
  });

  it('换掉文件后，旧的预览立刻失效', async () => {
    await start();
    await chooseBackup(payload);
    fireEvent.click(panel().getByRole('button', { name: '换一份备份' }));
    expect(panel().queryByRole('button', { name: '导入' })).toBeNull();
    // 新文件还没读完，不能拿旧内容去导入。
    choose(backupFile('slow.json', () => new Promise(() => {})));
    expect(panel().queryByRole('button', { name: '导入' })).toBeNull();
  });

  it('读得慢的文件被超过 15 MiB 的文件取代后，读完也不再生效', async () => {
    await start();
    let finish!: (text: string) => void;
    const slow = new Promise<string>((resolve) => {
      finish = resolve;
    });
    choose(backupFile('slow.json', () => slow));
    const text = vi.fn(async () => '');
    choose(backupFile('large.json', text, 16 * 1024 * 1024));
    expect(panel().getByRole('alert').textContent).toBe('large.json：备份文件不能超过 15 MiB');
    finish(JSON.stringify(payload));
    await slow;
    await Promise.resolve();
    expect(panel().queryByRole('button', { name: '导入' })).toBeNull();
    expect(panel().getByRole('alert').textContent).toContain('large.json');
    // 太大的文件不去读。
    expect(text).not.toHaveBeenCalled();
  });

  it('把文件拖进来也可以', async () => {
    await start();
    fireEvent.drop(panel().getByRole('button', { name: /选择备份文件/ }), {
      dataTransfer: { files: [backupFile('dropped.json', async () => JSON.stringify(payload))] },
    });
    expect(await panel().findByText('dropped.json')).toBeTruthy();
    expect(panel().getByRole('button', { name: '导入' })).toBeTruthy();
  });

  it('可以粘贴内容；不是备份时说明原因，改一个字就收起原因', async () => {
    await start();
    fireEvent.click(panel().getByRole('button', { name: '粘贴内容' }));
    const input = panel().getByLabelText('备份内容');
    fireEvent.change(input, { target: { value: '{' } });
    fireEvent.click(panel().getByRole('button', { name: '核对内容' }));
    expect(panel().getByRole('alert').textContent).toContain('不是有效的 JSON');
    fireEvent.change(input, { target: { value: JSON.stringify(payload) } });
    expect(panel().queryByRole('alert')).toBeNull();
    fireEvent.click(panel().getByRole('button', { name: '核对内容' }));
    expect(panel().getByText('粘贴的内容')).toBeTruthy();
  });

  it.each([
    ['只有设置', settingsOnly, '备份里的设置会覆盖现有的同一项设置'],
    ['有站点和连接', payload, '全部换成备份里的'],
    ['更早版本的账号备份', { timestamp: 1, data: { accounts: payload.accounts } }, '全部换成备份里的'],
  ])('%s的备份，确认时写明会覆盖什么', async (_, value, text) => {
    await start();
    await chooseBackup(value);
    fireEvent.click(panel().getByRole('button', { name: '导入' }));
    expect((await screen.findByRole('dialog')).textContent).toContain(text);
  });
});

describe('导入结果', () => {
  it('全部写入但有设置待生效时，清空已选内容，并能重新应用', async () => {
    server.on({
      [IMPORT]: result({
        success: false,
        outcome: 'partial',
        message: '配置已导入，部分运行设置待生效',
        committedSections: ['preferences'],
        sectionResults: { preferences: 'committed', accounts: 'notRequested' },
        application: { state: 'pending', appliedFields: [], pendingFields: ['checkinCron'], restartRequired: true },
      }),
      'POST /api/settings/runtime/apply': { success: true },
    });
    await start();
    await chooseBackup(settingsOnly);
    await submit();
    const outcome = within(await screen.findByRole('status', { name: '导入结果' }));
    expect(outcome.getByText('只导入了一部分')).toBeTruthy();
    expect(outcome.getByText('配置已导入，部分运行设置待生效')).toBeTruthy();
    expect(server.requests(IMPORT)[0]!.body).toEqual({ data: settingsOnly });
    expect(await panel().findByRole('button', { name: /选择备份文件/ })).toBeTruthy();
    fireEvent.click(outcome.getByRole('button', { name: '让 1 项设置生效' }));
    await waitFor(() => expect(outcome.queryByRole('button', { name: /项设置生效/ })).toBeNull());
  });

  it('只写入一部分时保留选好的内容，可以重试', async () => {
    server.on({
      [IMPORT]: reply(
        500,
        result({
          success: false,
          allImported: false,
          outcome: 'partial',
          message: '设置段导入失败',
          committedSections: ['accounts'],
          sectionResults: { accounts: 'committed', preferences: 'failed' },
        }),
      ),
    });
    await start();
    await chooseBackup(payload);
    await submit();
    const outcome = within(await screen.findByRole('status', { name: '导入结果' }));
    expect(outcome.getByText('账号与路由').nextElementSibling?.textContent).toBe('已导入');
    expect(outcome.getByText('设置').nextElementSibling?.textContent).toBe('失败');
    expect(panel().getByRole('button', { name: '导入' })).toBeTruthy();
  });

  it('没有收到结果时提醒去核对，不当成失败也不当成成功', async () => {
    server.on({ [IMPORT]: reply(502, { message: '连接中断' }) });
    await start();
    await chooseBackup(payload);
    await submit();
    expect(await screen.findByText('不确定导入是否完成')).toBeTruthy();
    expect(panel().getByRole('button', { name: '导入' })).toBeTruthy();
  });

  it('从 All API Hub 导入后写明导入、跳过和忽略了什么', async () => {
    server.on({
      [IMPORT]: result({
        summary: {
          importedSites: 2,
          importedAccounts: 3,
          importedProfiles: 1,
          skippedAccounts: 1,
          ignoredSections: ['accounts.bookmarks'],
        },
        warnings: ['跳过账号 a：access_token 缺失'],
      }),
    });
    await start();
    await chooseBackup({ timestamp: 1, accounts: { accounts: [{}, {}, {}, {}], bookmarks: [{}] } });
    expect(panel().getByText('不会导入书签')).toBeTruthy();
    await submit();
    expect(
      await screen.findByText('导入了 2 个站点、4 个连接，跳过 1 个账号，没有导入书签'),
    ).toBeTruthy();
    expect(screen.getByText('跳过账号 a：access_token 缺失')).toBeTruthy();
  });
});

describe('导出', () => {
  it('按选好的范围导出；失败时说明原因', async () => {
    server.on({ 'GET /api/settings/backup/export': reply(500, { message: '导出失败，请重试' }) });
    await start();
    const exporting = within(screen.getByRole('region', { name: '导出备份' }));
    fireEvent.click(exporting.getByRole('button', { name: '设置' }));
    fireEvent.click(exporting.getByRole('button', { name: '下载' }));
    expect((await exporting.findByRole('alert')).textContent).toContain('导出失败，请重试');
    expect(server.requests('GET /api/settings/backup/export')[0]!.query.get('type')).toBe('preferences');
  });
});

describe('WebDAV 备份', () => {
  const card = async () => within(await screen.findByRole('region', { name: 'WebDAV 备份' }));

  it('第一次填完就启用', async () => {
    let state = webdav();
    server.on({
      [WEBDAV]: () => state,
      [SAVE_WEBDAV]: () => {
        state = webdav({ ...configured, autoSyncEnabled: false });
        return state;
      },
    });
    await start();
    fireEvent.click(screen.getByRole('button', { name: /WebDAV 备份/ }));
    const editor = within(await screen.findByRole('dialog', { name: 'WebDAV 备份' }));
    expect(editor.queryByRole('button', { name: '移除' })).toBeNull();
    const address = editor.getByLabelText('文件地址');
    fireEvent.change(address, { target: { value: 'dav.example.test' } });
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    expect(editor.getByRole('alert').textContent).toBe('文件地址要以 http:// 或 https:// 开头');
    fireEvent.change(address, { target: { value: configured.fileUrl } });
    fireEvent.change(editor.getByLabelText('密码'), { target: { value: 'secret' } });
    fireEvent.click(editor.getByRole('button', { name: '保存' }));
    const shown = await card();
    expect(shown.getByText('还没有上传过')).toBeTruthy();
    expect(server.requests(SAVE_WEBDAV)[0]!.body).toMatchObject({
      enabled: true,
      fileUrl: configured.fileUrl,
      password: 'secret',
      autoSyncEnabled: false,
    });
  });

  it('出错时写原因，也写上一次同步是什么时候', async () => {
    server.on({
      [WEBDAV]: webdav(configured, { lastSyncAt: '2026-01-02T00:00:00.000Z', lastError: '空间不足' }),
    });
    renderPage(<ImportExportPage />);
    const shown = await card();
    expect(shown.getByRole('alert').textContent).toBe('空间不足');
    expect(shown.getByText(/^上次同步/)).toBeTruthy();
    expect(shown.getByText('自动上传：每天 03:00')).toBeTruthy();
  });

  it('停用时一起关掉定时上传，不改动密码', async () => {
    server.on({ [WEBDAV]: webdav(configured), [SAVE_WEBDAV]: webdav({ ...configured, enabled: false }) });
    renderPage(<ImportExportPage />);
    fireEvent.click((await card()).getByRole('switch', { name: '启用 WebDAV 备份' }));
    expect(await screen.findByText('已停用 WebDAV 备份')).toBeTruthy();
    const body = server.requests(SAVE_WEBDAV)[0]!.body;
    expect(body).toMatchObject({ enabled: false, autoSyncEnabled: false });
    expect(body).not.toHaveProperty('password');
  });

  it('恢复前写明来源和会覆盖什么，恢复后显示导入结果', async () => {
    server.on({
      [WEBDAV]: webdav(configured),
      'POST /api/settings/backup/webdav/import': result(),
    });
    renderPage(<ImportExportPage />);
    fireEvent.click((await card()).getByRole('button', { name: '恢复' }));
    const dialog = await screen.findByRole('dialog', { name: '从 WebDAV 恢复' });
    expect(dialog.textContent).toContain(configured.fileUrl);
    expect(dialog.textContent).toContain('全部换成备份里的');
    expect(server.writes()).toEqual([]);
    fireEvent.click(within(dialog).getByRole('button', { name: '恢复并覆盖' }));
    expect(await screen.findByRole('status', { name: '导入结果' })).toBeTruthy();
  });

  it('移除后清空地址和密码，变回未设置', async () => {
    let state = webdav(configured);
    server.on({
      [WEBDAV]: () => state,
      [SAVE_WEBDAV]: () => {
        state = webdav();
        return state;
      },
    });
    renderPage(<ImportExportPage />);
    fireEvent.click((await card()).getByRole('button', { name: '设置' }));
    const editor = within(await screen.findByRole('dialog', { name: 'WebDAV 备份' }));
    fireEvent.click(editor.getByRole('button', { name: '移除' }));
    const confirm = await screen.findByRole('dialog', { name: '移除 WebDAV 备份？' });
    fireEvent.click(within(confirm).getByRole('button', { name: '移除' }));
    expect(await screen.findByText('定时把备份上传到网盘')).toBeTruthy();
    expect(server.requests(SAVE_WEBDAV)[0]!.body).toMatchObject({
      enabled: false,
      fileUrl: '',
      username: '',
      clearPassword: true,
      autoSyncEnabled: false,
    });
  });
});
