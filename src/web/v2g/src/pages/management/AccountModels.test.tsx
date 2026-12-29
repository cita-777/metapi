// @vitest-environment jsdom
import { rebuilt } from '@/testing/routeRpc';
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { confirmWith, renderPage, server, setupPageTests } from '@/testing/page';
import { account } from '@/testing/records';
import { AccountModels } from './AccountModels';

setupPageTests();

function mockCoarsePointer() {
  const original = window.matchMedia;
  vi.stubGlobal('matchMedia', (query: string) => ({
    ...original(query),
    get matches() {
      return query === '(pointer: coarse)' ? true : original(query).matches;
    },
  }));
}

function serveModels() {
  let disabled = new Set(['model-disabled']);
  server.on({
    'GET /api/trpc/accounts.models': () => ({
      siteId: 1,
      siteName: '晨星',
      totalCount: 2,
      disabledCount: disabled.size,
      models: [
        { name: 'vendor/very-long-model-name-flash:batch', latencyMs: 120, disabled: disabled.has('vendor/very-long-model-name-flash:batch'), isManual: false },
        { name: 'model-disabled', latencyMs: null, disabled: disabled.has('model-disabled'), isManual: false },
      ],
    }),
    'GET /api/trpc/sites.disabledModels': () => ({ siteId: 1, models: [...disabled] }),
    'POST /api/trpc/sites.replaceDisabledModels': ({ body }: { body: { models: string[] } }) => {
      disabled = new Set(body.models);
      return { siteId: 1, models: body.models };
    },
    'POST /api/trpc/routes.rebuild': rebuilt,
  });
}

describe('连接模型列表', () => {
  it('搜索不区分大小写，添加时保留大小写不同的模型名', async () => {
    server.on({
      'GET /api/trpc/accounts.models': {
        siteId: 1, siteName: '站点', totalCount: 1, disabledCount: 0,
        models: [{ name: 'Model-A', latencyMs: null, disabled: false, isManual: false }],
      },
      'POST /api/trpc/accounts.addModels': { id: 1 },
    });
    renderPage(<AccountModels account={account()} onBack={() => {}} />);
    await screen.findByText('Model-A');
    const search = screen.getByRole('searchbox', { name: '搜索或添加模型' });
    fireEvent.change(search, { target: { value: 'model-a' } });
    expect(screen.getByText('Model-A')).toBeTruthy();
    expect(screen.getByRole('button', { name: '添加 model-a' })).toBeTruthy();
    fireEvent.change(search, { target: { value: 'Model-A, model-a, model-a' } });
    fireEvent.click(screen.getByRole('button', { name: '添加 model-a' }));
    await screen.findByText('添加了 1 个模型');
    expect(server.requests('POST /api/trpc/accounts.addModels')[0]?.body).toEqual({ id: 1, models: ['model-a'] });
  });

  it('触屏上禁用前先弹确认并写明影响整个站点，取消不提交，恢复不用确认', async () => {
    mockCoarsePointer();
    serveModels();
    renderPage(<AccountModels account={account({ id: 11, siteId: 1, displayName: '主力' })} onBack={() => {}} />, { width: 390 });

    fireEvent.click(await screen.findByRole('button', { name: '禁用 vendor/very-long-model-name-flash:batch' }));
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog.textContent).toContain('在整个站点禁用这个模型？');
    expect(dialog.textContent).toContain('所有连接上都会停用');
    expect(server.writes()).toEqual([]);

    fireEvent.click(within(dialog).getByRole('button', { name: '取消' }));
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
    expect(server.writes()).toEqual([]);

    fireEvent.click(screen.getByRole('button', { name: '禁用 vendor/very-long-model-name-flash:batch' }));
    await confirmWith('禁用');
    await screen.findByText('模型已在这个站点禁用');
    expect(server.requests('POST /api/trpc/sites.replaceDisabledModels')[0]?.body).toEqual({
      siteId: 1, scope: 'ordinary',
      models: ['model-disabled', 'vendor/very-long-model-name-flash:batch'],
    });

    // 恢复模型不需要二次确认。
    fireEvent.click(screen.getByRole('button', { name: '恢复 model-disabled' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    await screen.findByText('模型已恢复');
    expect(server.requests('POST /api/trpc/sites.replaceDisabledModels')[1]?.body).toEqual({
      siteId: 1, scope: 'ordinary',
      models: ['vendor/very-long-model-name-flash:batch'],
    });
  });

  it('桌面端禁用模型不弹确认，直接提交', async () => {
    serveModels();
    renderPage(<AccountModels account={account({ id: 11, siteId: 1, displayName: '主力' })} onBack={() => {}} />);

    fireEvent.click(await screen.findByRole('button', { name: '禁用 vendor/very-long-model-name-flash:batch' }));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    await screen.findByText('模型已在这个站点禁用');
    expect(server.requests('POST /api/trpc/sites.replaceDisabledModels')[0]?.body).toEqual({
      siteId: 1, scope: 'ordinary',
      models: ['model-disabled', 'vendor/very-long-model-name-flash:batch'],
    });
  });
});
