import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import { collectText, flushMicrotasks } from '../test-utils/renderer.js';
import { MemoryRouter } from 'react-router-dom';
import { ToastProvider } from '../components/Toast.js';
import NotificationSettings from './NotificationSettings.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    getRuntimeSettings: vi.fn(),
    updateRuntimeSettings: vi.fn(),
    testNotification: vi.fn(),
  },
}));

vi.mock('../api.js', () => ({
  api: apiMock,
}));

describe('NotificationSettings', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    apiMock.getRuntimeSettings.mockResolvedValue({
      webhookUrl: '',
      barkUrl: '',
      webhookEnabled: true,
      barkEnabled: true,
      serverChanEnabled: false,
      telegramEnabled: true,
      telegramApiBaseUrl: 'https://tg-proxy.example.com',
      telegramChatId: '-1001234567890',
      telegramMessageThreadId: '77',
      telegramBotTokenMasked: '1234****token',
      telegramUseSystemProxy: false,
      smtpEnabled: false,
      smtpHost: '',
      smtpPort: 587,
      smtpSecure: false,
      smtpUser: '',
      smtpFrom: '',
      smtpTo: '',
      notifyCooldownSec: 300,
    });
    apiMock.updateRuntimeSettings.mockResolvedValue({
      success: true,
      telegramApiBaseUrl: 'https://proxy.example.com/custom',
      telegramMessageThreadId: '88',
      telegramBotTokenMasked: '1234****token',
    });
    apiMock.testNotification.mockResolvedValue({ success: true });
  });

  afterEach(() => {
    vi.clearAllMocks();
  });

  it('shows a partial delivery as an error even when the test request succeeded', async () => {
    const message = '通知测试：成功 1/2，失败 1';
    apiMock.testNotification.mockResolvedValueOnce({ success: false, anySucceeded: true, message });
    let root!: WebTestRenderer;
    try {
      await act(async () => {
        root = create(<MemoryRouter><ToastProvider><NotificationSettings /></ToastProvider></MemoryRouter>);
      });
      const button = root.root.findAllByType('button').find((node) => collectText(node).includes('发送测试通知'))!;
      await act(async () => { await button.props.onClick(); });
      expect(collectText(root.root.find((node) => node.props.className?.trim?.() === 'toast toast-error'))).toBe(message);
    } finally {
      await act(async () => root?.unmount());
    }
  });

  it('loads and saves telegram api base url and topic id', async () => {
    let root!: WebTestRenderer;
    try {
      await act(async () => {
        root = create(
          <MemoryRouter>
            <ToastProvider>
              <NotificationSettings />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const proxyInput = root.root.find((node) => (
        node.type === 'input'
        && node.props.placeholder === '例如: https://your-proxy.example.com'
      ));
      expect(proxyInput.props.value).toBe('https://tg-proxy.example.com');

      const topicInput = root.root.find((node) => (
        node.type === 'input'
        && node.props.placeholder === '例如: 77'
      ));
      expect(topicInput.props.value).toBe('77');

      await act(async () => {
        proxyInput.props.onChange({ target: { value: 'https://proxy.example.com/custom/' } });
        topicInput.props.onChange({ target: { value: '88' } });
      });

      const saveButton = root.root.find((node) => (
        node.type === 'button'
        && typeof node.props.onClick === 'function'
        && collectText(node).includes('保存通知设置')
      ));
      await act(async () => {
        saveButton.props.onClick();
      });
      await flushMicrotasks();

      expect(apiMock.updateRuntimeSettings).toHaveBeenCalledWith(expect.objectContaining({
        telegramApiBaseUrl: 'https://proxy.example.com/custom/',
        telegramMessageThreadId: '88',
      }));
    } finally {
      root?.unmount();
    }
  });

  it('loads and saves telegram use system proxy toggle', async () => {
    apiMock.getRuntimeSettings.mockResolvedValue({
      webhookUrl: '',
      barkUrl: '',
      webhookEnabled: true,
      barkEnabled: true,
      serverChanEnabled: false,
      telegramEnabled: true,
      telegramApiBaseUrl: 'https://api.telegram.org',
      telegramChatId: '-1001234567890',
      telegramBotTokenMasked: '1234****token',
      telegramUseSystemProxy: false,
      smtpEnabled: false,
      smtpHost: '',
      smtpPort: 587,
      smtpSecure: false,
      smtpUser: '',
      smtpFrom: '',
      smtpTo: '',
      notifyCooldownSec: 300,
    });

    let root!: WebTestRenderer;
    try {
      await act(async () => {
        root = create(
          <MemoryRouter>
            <ToastProvider>
              <NotificationSettings />
            </ToastProvider>
          </MemoryRouter>,
        );
      });
      await flushMicrotasks();

      const allCheckboxes = root.root.findAll((node) => (
        node.type === 'input' && node.props.type === 'checkbox'
      ));
      const proxyCheckbox = allCheckboxes.find((node) => {
        const parent = node.parent;
        if (!parent) return false;
        const text = collectText(parent);
        return text.includes('使用系统代理');
      });
      expect(proxyCheckbox).toBeTruthy();
      expect(proxyCheckbox!.props.checked).toBe(false);

      await act(async () => {
        proxyCheckbox!.props.onChange({ target: { checked: true } });
      });

      const saveButton = root.root.find((node) => (
        node.type === 'button'
        && typeof node.props.onClick === 'function'
        && collectText(node).includes('保存通知设置')
      ));
      await act(async () => {
        saveButton.props.onClick();
      });
      await flushMicrotasks();

      expect(apiMock.updateRuntimeSettings).toHaveBeenCalledWith(expect.objectContaining({
        telegramUseSystemProxy: true,
      }));
    } finally {
      root?.unmount();
    }
  });
});
