// @vitest-environment jsdom
import { act, createRef } from 'react';
import { expect, it, vi } from 'vitest';
import { renderDom } from '../test-utils/renderer.js';
import ConversationComposer from './model-tester/ConversationComposer.js';

it('可按文件名移除指定附件，输入法确认时按回车不会发送', async () => {
  const remove = vi.fn();
  const send = vi.fn();
  const composer = await renderDom(
    <ConversationComposer
      isMobile={false} sending={false} customRequestMode={false} canSend
      conversationFileCapability={{ supported: true }} conversationFileSupported
      conversationFileAccept="text/plain" conversationFileHint="" conversationFileInputRef={createRef()}
      conversationFiles={['a', 'b'].map((id) => ({
        localId: id, name: `${id}.txt`, dataUrl: 'data:text/plain,abc', mimeType: 'text/plain', status: 'pending',
      }))}
      input="你好" inputBaseStyle={{}} onInputChange={vi.fn()} onFilesChange={vi.fn()}
      onRemoveConversationFile={remove} onSend={send} onStop={vi.fn()}
    />,
  );
  const removeButton = composer.querySelector<HTMLButtonElement>('button[aria-label="移除附件 b.txt"]');
  expect(removeButton).not.toBeNull();
  await act(async () => removeButton!.click());
  expect(remove).toHaveBeenCalledWith('b');

  const input = composer.querySelector('textarea')!;
  const enter = (isComposing: boolean) => input.dispatchEvent(new KeyboardEvent('keydown', {
    key: 'Enter', bubbles: true, cancelable: true, isComposing,
  }));
  expect(enter(true)).toBe(true);
  expect(send).not.toHaveBeenCalled();
  expect(enter(false)).toBe(false);
  expect(send).toHaveBeenCalledOnce();
});
