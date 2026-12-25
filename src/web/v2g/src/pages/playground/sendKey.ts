import type { KeyboardEvent } from 'react';

/** 回车发送，Shift+回车换行。选输入法候选词时的回车不算。 */
export function isSendKey(event: KeyboardEvent): boolean {
  if (event.key !== 'Enter' || event.shiftKey) return false;
  if (event.nativeEvent.isComposing || event.keyCode === 229) return false;
  // 触屏键盘打不出 Shift+回车，回车留给换行，用按钮发送。
  return !window.matchMedia('(pointer: coarse)').matches || event.metaKey || event.ctrlKey;
}
