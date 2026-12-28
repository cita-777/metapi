import { describe, expect, it, vi } from 'vitest';
import { attachDesktopUnloadGuard } from './unloadGuard.js';

function attemptUnload(choice: number) {
  const showMessageBoxSync = vi.fn(() => choice);
  const onStay = vi.fn();
  const preventDefault = vi.fn();
  attachDesktopUnloadGuard({
    webContents: {
      on(event, listener) {
        expect(event).toBe('will-prevent-unload');
        listener({ preventDefault });
      },
    },
    showMessageBoxSync,
    onStay,
  });
  return { showMessageBoxSync, onStay, preventDefault };
}

describe('桌面端刷新或退出时还有改动没保存完', () => {
  it('默认等待，取消对话框也保留页面并撤销退出状态', () => {
    const { showMessageBoxSync, onStay, preventDefault } = attemptUnload(0);
    expect(showMessageBoxSync).toHaveBeenCalledWith(expect.objectContaining({
      message: expect.stringContaining('尚未保存完成'),
      buttons: ['继续等待', '仍然离开'],
      defaultId: 0,
      cancelId: 0,
      noLink: true,
    }));
    expect(preventDefault).not.toHaveBeenCalled();
    expect(onStay).toHaveBeenCalledOnce();
  });

  it('只有明确选择仍然离开才放行卸载', () => {
    const { onStay, preventDefault } = attemptUnload(1);
    expect(preventDefault).toHaveBeenCalledOnce();
    expect(onStay).not.toHaveBeenCalled();
  });
});
