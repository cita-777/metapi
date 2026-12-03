import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { MemoryRouter } from 'react-router-dom';
import Sites from './Sites.js';

const api = vi.hoisted(() => ({
  getSites: vi.fn(), getSiteCheckinPresets: vi.fn(), detectSiteCheckin: vi.fn(), updateSite: vi.fn(),
  getSiteDisabledModels: vi.fn().mockResolvedValue({ models: [] }),
  getSiteAvailableModels: vi.fn().mockResolvedValue({ models: [] }),
}));
vi.mock('../api.js', () => ({ api }));
vi.mock('../components/Toast.js', () => ({ useToast: () => ({ success: vi.fn(), error: vi.fn(), info: vi.fn() }) }));
const presetId = 'sub2api-pro-redeem';
const site = { id: 7, name: '测试站点', url: 'http://localhost/panel', platform: 'sub2api', status: 'active',
  checkinPreset: presetId, checkinDetection: { state: 'unknown', accountId: 1, detectedAt: '2026-12-03T01:00:00Z' } };
let root: ReactTestRenderer;
beforeEach(() => {
  vi.clearAllMocks();
  api.detectSiteCheckin.mockReset();
  api.getSites.mockResolvedValue([site]);
  api.getSiteCheckinPresets.mockResolvedValue([{ id: presetId, label: '每日签到', platform: 'sub2api', automationMode: 'automatic' }]);
});
afterEach(() => { if (root) act(() => root.unmount()); });
async function openEditor() {
  await act(async () => { root = create(<MemoryRouter><Sites /></MemoryRouter>); });
  const edit = root.root.findAll((node) => node.type === 'button' && (node.props.title === '编辑' || node.props.children === '编辑'))[0];
  expect(edit).toBeDefined();
  await act(async () => { edit.props.onClick(); });
}
it('shows the stored Chinese result/time and re-detects without changing a hand-picked preset', async () => {
  api.detectSiteCheckin.mockResolvedValue({ state: 'matched', presetId, accountId: 1, detectedAt: '2026-12-03T02:00:00Z' });
  await openEditor();
  expect(JSON.stringify(root.toJSON())).toContain('签到检测未匹配');
  expect(root.root.findByType('time').props.dateTime).toBe(site.checkinDetection.detectedAt);
  const detect = root.root.find((node) => node.type === 'button' && node.props.children === '重新检测');
  await act(async () => { detect.props.onClick(); });
  expect(api.detectSiteCheckin).toHaveBeenCalledWith(7);
  expect(JSON.stringify(root.toJSON())).toContain('已匹配签到预设');
  expect(root.root.findByProps({ id: 'site-checkin-preset' }).props.value).toBe(presetId);
  expect(api.updateSite).not.toHaveBeenCalled();
});
it('keeps temporary errors retryable and disables detection for unsaved identity edits', async () => {
  api.detectSiteCheckin.mockResolvedValue({ state: 'temporary_failure', accountId: 1, detectedAt: '2026-12-03T02:00:00Z' });
  await openEditor();
  await act(async () => { root.root.find((node) => node.type === 'button' && node.props.children === '重新检测').props.onClick(); });
  expect(JSON.stringify(root.toJSON())).toContain('签到检测暂时失败');
  expect(root.root.find((node) => node.type === 'button' && node.props.children === '重新检测').props.disabled).toBe(false);
  await act(async () => { root.root.findByProps({ 'data-testid': 'site-primary-url-input' }).props.onChange({ target: { value: 'http://localhost/changed' } }); });
  expect(root.root.find((node) => node.type === 'button' && node.props.children === '重新检测').props.disabled).toBe(true);
});

it('shows the API rejection reason and clears it on a successful retry', async () => {
  api.detectSiteCheckin
    .mockRejectedValueOnce(new Error('签到检测期间站点设置已变更，请重试'))
    .mockResolvedValueOnce({ state: 'matched', presetId, accountId: 1, detectedAt: '2026-12-03T02:00:00Z' });
  await openEditor();
  const detect = () => root.root.find((node) => node.type === 'button' && node.props.children === '重新检测');

  await act(async () => { await detect().props.onClick(); });
  expect(root.root.findByProps({ role: 'alert' }).props.children).toBe('签到检测期间站点设置已变更，请重试');
  expect(detect().props.disabled).toBe(false);
  expect(root.root.findByType('time').props.dateTime).toBe(site.checkinDetection.detectedAt);

  await act(async () => { await detect().props.onClick(); });
  expect(root.root.findAllByProps({ role: 'alert' })).toHaveLength(0);
  expect(JSON.stringify(root.toJSON())).toContain('已匹配签到预设');
});

it.each([new Error('  '), undefined])('uses the retry message if the rejection has no useful text (%s)', async (error) => {
  api.detectSiteCheckin.mockRejectedValueOnce(error);
  await openEditor();

  await act(async () => {
    await root.root.find((node) => node.type === 'button' && node.props.children === '重新检测').props.onClick();
  });
  expect(root.root.findByProps({ role: 'alert' }).props.children).toBe('签到检测请求失败，请稍后重试');
});
