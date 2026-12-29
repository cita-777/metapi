// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it } from 'vitest';
import { renderPage, reply, server, setupPageTests } from '@/testing/page';
import { DatabasePanel } from './DatabasePanel';

setupPageTests();

const TEST = 'POST /api/trpc/database.test';
const MIGRATE = 'POST /api/trpc/database.migrate';
const SAVE = 'POST /api/trpc/database.save';
const sqlite = { dialect: 'sqlite', connection: '(default sqlite path)', ssl: false };

function serve(change: object = {}) {
  server.on({
    'GET /api/trpc/database.state': {
      active: sqlite,
      saved: null,
      restartRequired: false,
      ...change,
    },
    [TEST]: { dialect: 'postgres', connection: 'db.test', ssl: false },
    [MIGRATE]: {
      dialect: 'postgres', connection: 'db.test', overwrite: false, version: 'v2', timestamp: 123,
      rows: { sites: 3, accounts: 12, accountTokens: 5, tokenRoutes: 2, routeChannels: 9, settings: 40 },
    },
    [SAVE]: { active: sqlite, saved: sqlite, restartRequired: false },
  });
}

const openForm = async () => {
  renderPage(<DatabasePanel />);
  await screen.findByRole('region', { name: '正在使用的数据库' });
  fireEvent.click(screen.getByRole('button', { name: '更换数据库' }));
};
const type = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
const paste = (label: string, text: string) =>
  fireEvent.paste(screen.getByLabelText(label), { clipboardData: { getData: () => text } });
const step = (title: string) =>
  within(screen.getByText(title).closest('li')!).getByRole('button') as HTMLButtonElement;
const confirm = async (title: string, label: string) => {
  const dialog = await screen.findByRole('dialog', { name: title });
  fireEvent.click(within(dialog).getByRole('button', { name: label }));
};

beforeEach(() => serve());

describe('正在使用的数据库', () => {
  it('没有指定文件时写“默认数据文件”', async () => {
    renderPage(<DatabasePanel />);
    expect(await screen.findByText('默认数据文件')).toBeTruthy();
  });

  it('保存过新数据库但还没重启时，写明重启后用哪个', async () => {
    serve({
      active: { dialect: 'postgres', connection: 'postgres://app:***@db.example.test/a', ssl: true },
      saved: { dialect: 'mysql', connection: 'mysql://app:***@db.example.test/b', ssl: false },
      restartRequired: true,
    });
    renderPage(<DatabasePanel />);
    const current = await screen.findByRole('region', { name: '正在使用的数据库' });
    expect(current.textContent).toContain('SSL');
    expect(current.textContent).toContain('重启后改用 MySQL');
    expect(current.textContent).toContain('mysql://app:***@db.example.test/b');
  });
});

describe('更换数据库', () => {
  it('分开填写主机和密码，提交时拼成连接地址；没填完不能继续', async () => {
    await openForm();
    expect(step('测试连接').disabled).toBe(true);
    type('主机', 'db.example.test');
    expect(step('测试连接').disabled).toBe(true);
    type('数据库名', 'metapi');
    type('用户名', 'app');
    type('密码', 'p@ss/word');
    fireEvent.click(screen.getByRole('switch', { name: '使用 SSL 连接' }));
    fireEvent.click(step('测试连接'));
    expect(await screen.findByText('可以连接到目标数据库')).toBeTruthy();
    expect(server.requests(TEST)[0]!.body).toEqual({
      dialect: 'postgres',
      connectionString: 'postgres://app:p%40ss%2Fword@db.example.test:5432/metapi',
      ssl: true,
    });
  });

  it('把整个连接地址粘贴到主机里，类型和其余各项一起填好', async () => {
    await openForm();
    paste('主机', 'mysql://app:secret@db.example.test:3307/metapi?ssl=true');
    expect(screen.getByLabelText('主机')).toHaveProperty('value', 'db.example.test');
    expect(screen.getByLabelText('端口')).toHaveProperty('value', '3307');
    expect(screen.getByLabelText('数据库名')).toHaveProperty('value', 'metapi');
    expect(screen.getByRole('button', { name: 'MySQL' }).getAttribute('aria-pressed')).toBe('true');
    expect(screen.getByRole('switch', { name: '使用 SSL 连接' }).getAttribute('aria-checked')).toBe('true');
  });

  it('带有其他参数的地址整个保留，也可以自己切换填写方式', async () => {
    await openForm();
    const address = 'mysql://app:secret@db.example.test:3307/metapi?charset=utf8mb4';
    paste('主机', address);
    expect(screen.getByLabelText('连接地址')).toHaveProperty('value', address);
    fireEvent.click(screen.getByRole('button', { name: '分开填写' }));
    expect(screen.getByLabelText('用户名')).toHaveProperty('value', 'app');
    fireEvent.click(screen.getByRole('button', { name: '直接填连接地址' }));
    expect(screen.getByLabelText('连接地址')).toHaveProperty(
      'value',
      'mysql://app:secret@db.example.test:3307/metapi',
    );
  });

  it('SQLite 填文件路径，不问 SSL', async () => {
    await openForm();
    fireEvent.click(screen.getByRole('button', { name: 'SQLite' }));
    expect(screen.queryByRole('switch', { name: '使用 SSL 连接' })).toBeNull();
    type('数据库文件路径', '/app/data/other.db');
    fireEvent.click(step('测试连接'));
    await waitFor(() =>
      expect(server.requests(TEST)[0]!.body).toMatchObject({
        dialect: 'sqlite',
        connectionString: '/app/data/other.db',
      }),
    );
  });

  it('迁移前说明会不会清空目标，完成后写出复制了多少', async () => {
    await openForm();
    paste('主机', 'postgres://app:secret@db.example.test/metapi');
    fireEvent.click(step('迁移数据'));
    let dialog = await screen.findByRole('dialog', { name: '迁移数据' });
    expect(dialog.textContent).toContain('已有数据时会停止');
    fireEvent.click(within(dialog).getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: '迁移数据' })).toBeNull());
    fireEvent.click(screen.getByRole('switch', { name: '目标数据库有数据时先清空' }));
    fireEvent.click(step('迁移数据'));
    dialog = await screen.findByRole('dialog', { name: '迁移数据' });
    expect(dialog.textContent).toContain('原有的 Metapi 数据会先清空');
    fireEvent.click(within(dialog).getByRole('button', { name: '开始迁移' }));
    expect(
      await screen.findByText('已复制 3 个站点、12 个连接、5 个令牌、2 条路由、9 条通道、40 项设置'),
    ).toBeTruthy();
    expect(server.requests(MIGRATE).map(({ body }) => (body as { overwrite: boolean }).overwrite)).toEqual([true]);
  });

  it('换了目标以后，前面做完的步骤要重做', async () => {
    await openForm();
    paste('主机', 'postgres://app:secret@db.example.test/metapi');
    fireEvent.click(step('测试连接'));
    expect(await screen.findByText('已完成')).toBeTruthy();
    type('主机', 'other.example.test');
    expect(screen.queryByText('已完成')).toBeNull();
  });

  it('连不上时说明原因，这一步不算完成', async () => {
    server.on({ [TEST]: reply(400, { message: '用户名或密码不对' }) });
    await openForm();
    paste('主机', 'postgres://app:secret@db.example.test/metapi');
    fireEvent.click(step('测试连接'));
    expect((await screen.findByRole('alert')).textContent).toContain('用户名或密码不对');
    expect(screen.queryByText('已完成')).toBeNull();
  });

  it('保存前提醒先迁移，保存后重启才生效', async () => {
    await openForm();
    paste('主机', 'postgres://app:secret@db.example.test/metapi');
    fireEvent.click(step('重启后使用'));
    expect((await screen.findByRole('dialog')).textContent).toContain('请先完成数据迁移');
    await confirm('重启后使用新数据库', '保存');
    await waitFor(() =>
      expect(server.requests(SAVE)[0]!.body).toEqual({
        dialect: 'postgres',
        connectionString: 'postgres://app:secret@db.example.test:5432/metapi',
        ssl: false,
      }),
    );
  });
});
