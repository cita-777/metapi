// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { Composer } from './Composer';

setupPageTests();

it('不支持的附件写出完整文件名，不当成站点报错', async () => {
  renderPage(
    <Composer
      value="" onChange={vi.fn()} files={[]} onFilesChange={vi.fn()} onSend={vi.fn()} onStop={vi.fn()}
      running={false} ready started={false} piState="idle" protocol="openai"
      optionsOpen={false} optionsChanged={false} onToggleOptions={vi.fn()} modelPicker={null}
    />,
  );
  const file = new File(['x'], 'meeting recording.zip', { type: 'application/zip' });
  fireEvent.paste(screen.getByLabelText('输入消息'), { clipboardData: { files: [file] } });
  const alert = await screen.findByRole('alert');
  expect(alert.textContent).toBe('当前协议不支持附件：meeting recording.zip');
});
