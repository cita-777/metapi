import { describe, expect, it, vi } from 'vitest';
import { act } from 'react-test-renderer';
import { collectText, renderWithAct } from '../test-utils/renderer.js';
import SiteCreatedModal from './SiteCreatedModal.js';

describe('SiteCreatedModal', () => {
  it('uses the shared centered modal shell and close button instead of a native dialog skin', async () => {
    const onChoice = vi.fn();
    const onClose = vi.fn();
    const root = renderWithAct(
      <SiteCreatedModal
        siteName="Demo Site"
        onChoice={onChoice}
        onClose={onClose}
      />,
    );

    expect(root.root.findAllByType('dialog')).toHaveLength(0);

    const backdrop = root.root.find((node) => (
      typeof node.props.className === 'string'
      && node.props.className.includes('modal-backdrop')
    ));
    const footer = root.root.find((node) => (
      typeof node.props.className === 'string'
      && node.props.className.includes('modal-footer')
    ));
    const closeButton = root.root.find((node) => (
      node.type === 'button'
      && node.props['aria-label'] === '关闭弹框'
    ));

    expect(backdrop).toBeTruthy();
    expect(footer).toBeTruthy();

    await act(async () => {
      closeButton.props.onClick();
    });

    expect(onClose).toHaveBeenCalledTimes(1);
    expect(onChoice).not.toHaveBeenCalled();
  });

  it('only offers the supported API key method for a key-only preset', async () => {
    const onChoice = vi.fn();
    const onClose = vi.fn();
    const root = renderWithAct(
      <SiteCreatedModal
        siteName="CodingPlan"
        initializationPresetId="codingplan-openai"
        initialSegment="apikey"
        onChoice={onChoice}
        onClose={onClose}
      />,
    );

    const choiceButtons = root.root.findAll((node) => (
      node.type === 'button'
      && typeof node.props.onClick === 'function'
      && node.props['aria-label'] !== '关闭弹框'
      && collectText(node) !== '稍后配置'
    ));

    expect(choiceButtons.map((button) => collectText(button))).toEqual(['添加 API Key（推荐）']);
    await act(async () => {
      choiceButtons[0]!.props.onClick();
    });
    expect(onChoice).toHaveBeenCalledWith('apikey');
  });
});
