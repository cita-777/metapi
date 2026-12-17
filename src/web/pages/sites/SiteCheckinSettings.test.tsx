import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import { ToastProvider } from '../../components/Toast.js';
import SiteCheckinSettings from './SiteCheckinSettings.js';
import { createCheckinPreset } from '../../../server/shared/siteCheckin.js';
const { apiMock } = vi.hoisted(() => ({ apiMock: { getAccountsSnapshot: vi.fn(), getSiteCheckinStatus: vi.fn(), triggerCheckin: vi.fn() } }));
vi.mock('../../api.js', () => ({ api: apiMock }));
function button(root: ReturnType<typeof create>, label: string) { return root.root.findAll((node) => node.type === 'button').find((node) => node.children.join('').includes(label)); }
describe('SiteCheckinSettings', () => {
  beforeEach(() => { vi.clearAllMocks(); apiMock.getAccountsSnapshot.mockResolvedValue({ accounts: [{ id: 41, username: 'fixture', site: { id: 9 }, accessToken: '[masked]' }] }); });
  afterEach(() => vi.restoreAllMocks());
  it('saves without sending an upstream status or claim request', async () => {
    const onSave = vi.fn(async () => undefined);
    let root!: ReturnType<typeof create>;
    await act(async () => { root = create(<ToastProvider><SiteCheckinSettings site={{ id: 9, url: 'https://site.example', checkinConfig: null }} onSave={onSave} /></ToastProvider>); await Promise.resolve(); });
    await act(async () => { button(root, '保存签到设置')?.props.onClick(); await Promise.resolve(); });
    expect(onSave).toHaveBeenCalledWith(null);
    expect(apiMock.getSiteCheckinStatus).not.toHaveBeenCalled();
    expect(apiMock.triggerCheckin).not.toHaveBeenCalled();
    expect(root.root.findAll((node) => node.props['data-testid'] === 'site-checkin-settings')).toHaveLength(1);
    root.unmount();
  });
  it('keeps state read-only and only triggers a claim from the separate confirmed action', async () => {
    apiMock.getSiteCheckinStatus.mockResolvedValue({ outcome: 'ready', message: 'ready' });
    apiMock.triggerCheckin.mockResolvedValue({ queued: true, message: 'queued' });
    vi.spyOn(window, 'confirm').mockReturnValue(true);
    const onSave = vi.fn(async () => undefined);
    let root!: ReturnType<typeof create>;
    await act(async () => { root = create(<ToastProvider><SiteCheckinSettings site={{ id: 9, url: 'https://site.example', checkinConfig: createCheckinPreset('panel') }} onSave={onSave} /></ToastProvider>); await Promise.resolve(); });
    await act(async () => { button(root, '保存签到设置')?.props.onClick(); await Promise.resolve(); });
    await act(async () => { button(root, '仅读取签到状态')?.props.onClick(); await Promise.resolve(); });
    expect(apiMock.getSiteCheckinStatus).toHaveBeenCalledWith(9, 41);
    expect(apiMock.triggerCheckin).not.toHaveBeenCalled();
    await act(async () => { button(root, '立即签到')?.props.onClick(); await Promise.resolve(); });
    expect(window.confirm).toHaveBeenCalled();
    expect(apiMock.triggerCheckin).toHaveBeenCalledWith(41);
    expect(apiMock.getSiteCheckinStatus).toHaveBeenCalledTimes(1);
    root.unmount();
  });
});
