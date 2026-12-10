// @vitest-environment jsdom
import { act, create, type ReactTestRenderer } from 'react-test-renderer';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { api } from '../../../api';
import { I18nProvider } from '../i18n';
import { FilePicker } from '@/components/shared/FilePicker';
import { ConfirmAction } from './operations/OperationsUi';
import ImportExportPage from './ImportExportPage';

vi.mock('./operations/useOperations', async (load) => ({
  ...await load<typeof import('./operations/useOperations')>(),
  useBackup: () => ({ data: null, loading: false }),
  useOperationsAction: () => ({ busy: false, run: (operation: (options: object) => unknown) => operation({}) }),
}));
vi.mock('./operations/OperationsUi', () => ({ ConfirmAction: () => null }));
vi.mock('@/components/shared/ManagementUi', async (load) => ({
  ...await load<typeof import('@/components/shared/ManagementUi')>(),
  Choice: () => null,
}));

let root: ReactTestRenderer;
const payload = { version: '2.1', timestamp: 123, preferences: { settings: [] } };
const confirm = () => root.root.findByType(ConfirmAction).props;
async function selectFile(name: string, size: number, text: () => Promise<string>) {
  await act(async () => root.root.findByType(FilePicker).props.onChange({ target: { files: [{ name, size, text }] } }));
}

beforeEach(async () => {
  vi.stubGlobal('IS_REACT_ACT_ENVIRONMENT', true);
  vi.stubGlobal('localStorage', { getItem: () => 'zh' });
  await act(async () => { root = create(<I18nProvider><ImportExportPage /></I18nProvider>); });
});
afterEach(async () => {
  await act(async () => root?.unmount());
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('invalidates an old preview immediately and ignores reads superseded by an oversized file', async () => {
  const post = vi.spyOn(api, 'importBackup');
  await selectFile('first.json', 100, async () => JSON.stringify(payload));
  expect(confirm().busy).toBe(false);
  let resolve!: (text: string) => void;
  await selectFile('slow.json', 100, () => new Promise((done) => { resolve = done; }));
  expect(confirm().busy).toBe(true);
  await selectFile('large.json', 16 * 1024 * 1024, async () => '');
  await act(async () => resolve(JSON.stringify(payload)));
  expect(confirm().busy).toBe(true);
  await act(async () => { await confirm().onConfirm(); });
  expect(post).not.toHaveBeenCalled();
});

it('clears the submitted backup after all sections commit even if runtime application is pending', async () => {
  const post = vi.spyOn(api, 'importBackup').mockResolvedValue({
    success: false, allImported: true, outcome: 'partial', message: '设置待生效',
    committedSections: ['preferences'], sectionResults: { preferences: 'committed', accounts: 'notRequested' },
    application: { state: 'pending', appliedFields: [], pendingFields: ['checkinCron'], restartRequired: true },
  });
  await selectFile('settings.json', 100, async () => JSON.stringify(payload));
  await act(async () => { await confirm().onConfirm(); });
  expect(post).toHaveBeenCalledWith(payload, {});
  expect(root.root.findByType('textarea').props.value).toBe('');
  expect(confirm().busy).toBe(true);
  expect(root.root.findByProps({ title: '部分导入已提交' }).props.description).toBe('设置待生效');
});
