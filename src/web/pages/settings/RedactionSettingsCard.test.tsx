import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, create, type ReactTestInstance } from 'react-test-renderer';
import { ToastProvider } from '../../components/Toast.js';

import RedactionSettingsCard, { emptyRedactionDraft } from './RedactionSettingsCard.js';

const { apiMock } = vi.hoisted(() => ({
  apiMock: {
    previewRedaction: vi.fn(),
  },
}));

vi.mock('../../api.js', () => ({
  api: apiMock,
}));

function renderCard(overrides: {
  settings?: ReturnType<typeof emptyRedactionDraft>;
  onSave?: ReturnType<typeof vi.fn>;
} = {}) {
  const settings = overrides.settings ?? { ...emptyRedactionDraft(), redact: true };
  const onSave = overrides.onSave ?? vi.fn(async () => undefined);
  let renderer: ReturnType<typeof create> | null = null;
  act(() => {
    renderer = create(
      <ToastProvider>
        <RedactionSettingsCard
          settings={settings}
          setSettings={() => undefined}
          onSave={onSave as never}
          saving={false}
        />
      </ToastProvider>,
    );
  });
  return { renderer: renderer!, onSave };
}

function findByType(root: ReactTestInstance, type: string): ReactTestInstance[] {
  return root.findAll((node) => typeof node.type === 'string' && node.type === type);
}

function textOf(node: ReactTestInstance): string {
  return (node.children || []).map((child) => (typeof child === 'string' ? child : textOf(child))).join('');
}

describe('privacy masking settings card', () => {
  beforeEach(() => {
    apiMock.previewRedaction.mockReset();
  });

  it('renders the toggles, kinds and actions', () => {
    const { renderer } = renderCard();
    const text = textOf(renderer.root);
    expect(text).toContain('隐私脱敏');
    expect(text).toContain('脱敏密钥');
    expect(text).toContain('自定义规则');
  });

  it('sends the draft to onSave', async () => {
    const { renderer, onSave } = renderCard();
    const buttons = findByType(renderer.root, 'button');
    const save = buttons.find((b) => textOf(b).includes('保存隐私脱敏设置'));
    expect(save).toBeTruthy();
    await act(async () => {
      save!.props.onClick();
    });
    expect(onSave).toHaveBeenCalledTimes(1);
    expect(onSave.mock.calls[0][0]).toMatchObject({ redact: true });
  });

  it('previews masked text and shows only kinds and hints', async () => {
    apiMock.previewRedaction.mockResolvedValue({
      out: 'key {{API_KEY_abcdefgh}}',
      hits: [{ kind: 'API_KEY', by: 'rule', action: '', placeholder: '{{API_KEY_abcdefgh}}', head: 'sk-', len: 41 }],
    });
    const { renderer } = renderCard();
    const buttons = findByType(renderer.root, 'button');
    const preview = buttons.find((b) => textOf(b).includes('预览脱敏结果'));
    expect(preview).toBeTruthy();
    await act(async () => {
      preview!.props.onClick();
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(apiMock.previewRedaction).toHaveBeenCalledTimes(1);
    const text = textOf(renderer.root);
    expect(text).toContain('{{API_KEY_abcdefgh}}');
    expect(text).toContain('API_KEY');
    expect(text).toContain('41');
  });
});
