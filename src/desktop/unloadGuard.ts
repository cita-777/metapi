import type { MessageBoxSyncOptions } from 'electron';

interface AttachDesktopUnloadGuardInput {
  webContents: {
    on(event: 'will-prevent-unload', listener: (event: { preventDefault(): void }) => void): void;
  };
  showMessageBoxSync: (options: MessageBoxSyncOptions) => number;
  onStay: () => void;
}

export function attachDesktopUnloadGuard(input: AttachDesktopUnloadGuardInput): void {
  input.webContents.on('will-prevent-unload', (event) => {
    const choice = input.showMessageBoxSync({
      type: 'warning',
      title: 'Metapi',
      message: '还有改动尚未保存完成。',
      detail: '现在离开可能会丢失这些改动。建议等保存完成后再刷新或退出。',
      buttons: ['继续等待', '仍然离开'],
      defaultId: 0,
      cancelId: 0,
      noLink: true,
    });
    // Electron 的 preventDefault 在这里取消的是网页对卸载的阻止。
    if (choice === 1) event.preventDefault();
    else input.onStay();
  });
}
