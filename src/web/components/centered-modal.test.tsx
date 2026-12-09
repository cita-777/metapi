import { afterEach, describe, expect, it, vi } from 'vitest';
import { act, create } from 'react-test-renderer';
import CenteredModal from './CenteredModal.js';

describe('CenteredModal component', () => {
  const originalDocument = globalThis.document;

  afterEach(() => {
    globalThis.document = originalDocument;
  });

  it('does not close on backdrop click by default and exposes an explicit close button', async () => {
    const onClose = vi.fn();
    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <CenteredModal open onClose={onClose} title="测试弹框">
            <div>content</div>
          </CenteredModal>,
        );
      });

      const closeButton = root.root.find((node) => (
        node.type === 'button'
        && node.props['aria-label'] === '关闭弹框'
      ));

      const backdrop = root.root.find((node) => (
        typeof node.props.className === 'string'
        && node.props.className.includes('modal-backdrop')
      ));

      expect(backdrop.props.onClick).toBeUndefined();
      expect(onClose).not.toHaveBeenCalled();

      await act(async () => {
        closeButton.props.onClick();
      });

      expect(onClose).toHaveBeenCalledTimes(1);
    } finally {
      root?.unmount();
    }
  });

  it('renders safely without touching document.body or listeners when no usable body exists', async () => {
    globalThis.document = {
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
    } as unknown as Document;

    let root!: WebTestRenderer;

    try {
      await act(async () => {
        root = create(
          <CenteredModal open onClose={() => {}} title="测试弹框" closeOnEscape>
            <div>content</div>
          </CenteredModal>,
        );
      });

      expect(root.toJSON()).toBeTruthy();
      expect(globalThis.document.addEventListener).not.toHaveBeenCalled();
    } finally {
      root?.unmount();
    }
  });
});
