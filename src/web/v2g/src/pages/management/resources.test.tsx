import { act, create } from 'react-test-renderer';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { clearAuthSession, persistAuthSession } from '../../../../authSession';
import { api } from '../../../../api';
import { commandResult, commandWarnings, useResourceAction } from './resourceQueries';
import { SiteEditor } from './SiteEditor';
import SitesPage from '../SitesPage';
import { MemoryRouter } from 'react-router-dom';
import type { ReactNode } from 'react';

const notifications = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
const clearBatch = vi.hoisted(() => vi.fn());
vi.mock('../../../../i18n', async (load) => ({
  ...await load<typeof import('../../../../i18n')>(), useI18n: () => ({ t: (source: string) => source }),
}));
vi.mock('@/components/ui/toast', () => ({ toast: notifications }));
vi.mock('@/components/ui/controls', () => ({ Input: 'input' }));
vi.mock('@/components/ui/primitives', () => ({ Textarea: 'textarea' }));
vi.mock('@/components/ui/button', () => ({ Button: 'button' }));
vi.mock('./ModelScope', () => ({ ModelScope: () => null }));
vi.mock('./ResourceFeedback', () => ({ ResourceFeedback: () => null }));
vi.mock('@/components/shared/ManagementUi', () => ({
  Editor: ({ children }: { children: ReactNode }) => <div>{children}</div>,
  Field: ({ children }: { children: ReactNode }) => <label>{children}</label>,
  Choice: () => null, Toggle: () => null,
  PageHeading: () => null, Stats: () => null, CreateButton: () => null,
  RecordList: ({ batch }: { batch: (ids: string[], clear: () => void) => ReactNode }) => batch(['1', '2'], clearBatch),
}));

const invalidated = vi.hoisted(() => vi.fn());
const details = vi.hoisted(() => ({ disabled: [], available: [] }));
vi.mock('@/app/domainResources', () => ({
  invalidateDomains: invalidated,
  useDomainResource: (domains: string[]) => ({ data: domains.length === 1 ? [] : details, loading: false, error: null, reload: vi.fn() }),
}));
let root: ReturnType<typeof create> | undefined;
let action: ReturnType<typeof useResourceAction>;
function Harness() { action = useResourceAction(); return null; }

beforeEach(() => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  const values = new Map<string, string>();
  vi.stubGlobal('localStorage', { getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => { values.set(key, value); }, removeItem: (key: string) => { values.delete(key); } });
  persistAuthSession(undefined, 'admin-a');
  invalidated.mockClear(); notifications.success.mockClear(); notifications.error.mockClear();
});
afterEach(async () => { await act(async () => { root?.unmount(); }); root = undefined; clearAuthSession(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe('resource mutations', () => {
  it('clears the site batch selection on complete receipt and keeps it available after a partial write', async () => {
    clearBatch.mockClear();
    const batch = vi.spyOn(api, 'batchUpdateSites')
      .mockResolvedValueOnce({ success: true, successIds: [1, 2], failedItems: [] })
      .mockResolvedValueOnce({ success: true, successIds: [1], failedItems: [{ id: 2, message: 'Site not found' }] });
    await act(async () => { root = create(<MemoryRouter><SitesPage /></MemoryRouter>); });
    const [enable, disable] = root!.root.findAllByType('button');
    await act(async () => enable.props.onClick());
    expect(clearBatch).toHaveBeenCalledOnce();
    await act(async () => disable.props.onClick());
    expect(clearBatch).toHaveBeenCalledOnce();
    expect(batch.mock.calls.map(([payload]) => payload)).toEqual([
      { ids: [1, 2], action: 'enable' }, { ids: [1, 2], action: 'disable' },
    ]);
    expect(notifications.error).toHaveBeenCalledWith(expect.stringContaining('#2: Site not found'));
  });
  it('keeps partially successful quota batches reviewable with exact failures', () => {
    const result = commandResult({ success: false, refreshed: 1, failed: 1, items: [{ accountId: 1, success: true }, { accountId: 2, success: false, error: 'quota unavailable' }] });
    expect(commandWarnings(result)).toEqual(['#2: quota unavailable']);
  });

  it('rejects business failures and never announces or invalidates a later session from an old mutation', async () => {
    await act(async () => { root = create(<Harness />); });
    await act(async () => { await action.run(async () => ({ success: false, message: 'upstream refused' }), ['accounts']); });
    expect(action.error).toBe('upstream refused');
    expect(invalidated).not.toHaveBeenCalled();
    const deferred = { resolve: (_value: { success: boolean }) => {} };
    const promise = new Promise<{ success: boolean }>((resolve) => { deferred.resolve = resolve; });
    const pending = { value: Promise.resolve<unknown>(undefined) };
    await act(async () => { pending.value = action.run(() => promise, ['accounts']); });
    persistAuthSession(undefined, 'admin-b');
    await act(async () => { deferred.resolve({ success: true }); await pending.value; });
    expect(invalidated).not.toHaveBeenCalled();
    expect(notifications.success).not.toHaveBeenCalled();
  });

  it('keeps a failed background initialization visible instead of reporting queued as completed', async () => {
    vi.spyOn(api, 'getTask').mockResolvedValue({ success: true, task: { status: 'failed', error: 'discovery unavailable' } });
    await act(async () => { root = create(<Harness />); });
    await act(async () => { await action.run(async () => ({ id: 7, queued: true, jobId: 'task-7' }), ['accounts']); });
    expect(action.error).toBe('discovery unavailable');
    expect(notifications.success).not.toHaveBeenCalled();
  });

  it('reports failed items from a succeeded background task without a false success toast', async () => {
    vi.spyOn(api, 'getTask').mockResolvedValue({ success: true, task: { status: 'succeeded', result: { success: false, imported: 1, items: [{ accountId: 2, success: false, error: 'model discovery failed' }] } } });
    await act(async () => { root = create(<Harness />); });
    const result: { value?: unknown } = {};
    await act(async () => { result.value = await action.run(async () => ({ id: 7, queued: true, jobId: 'task-7' }), ['accounts']); });
    expect(commandWarnings(commandResult(result.value))).toEqual(['#2: model discovery failed']);
    expect(action.error).toContain('model discovery failed');
    expect(notifications.success).not.toHaveBeenCalled();
  });

  it('retries only disabled models after a site was already created', async () => {
    const createSite = vi.spyOn(api, 'addManagementSite').mockResolvedValue({ id: 12 });
    const updateSite = vi.spyOn(api, 'updateManagementSite').mockResolvedValue({ id: 12 });
    const disabled = vi.spyOn(api, 'updateSiteDisabledModels').mockRejectedValueOnce(new Error('model configuration unavailable')).mockResolvedValue({ siteId: 12, models: [] });
    const close = vi.fn();
    await act(async () => { root = create(<SiteEditor onClose={close} />); });
    const input = root?.root.findAllByType('input');
    await act(async () => { input?.[0].props.onChange({ target: { value: 'real site' } }); input?.[1].props.onChange({ target: { value: 'https://site.example.test' } }); });
    const editor = (await import('@/components/shared/ManagementUi')).Editor;
    await act(async () => { root?.root.findByType(editor).props.onSave(); });
    expect(createSite).toHaveBeenCalledTimes(1);
    expect(close).not.toHaveBeenCalled();
    expect(root?.root.findByType(editor).props.error).toBe('model configuration unavailable');
    await act(async () => { root?.root.findByType(editor).props.onSave(); });
    expect(createSite).toHaveBeenCalledTimes(1);
    expect(updateSite).not.toHaveBeenCalled();
    expect(disabled).toHaveBeenCalledTimes(2);
    expect(close).toHaveBeenCalledOnce();
  });
});
