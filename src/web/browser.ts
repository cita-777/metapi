export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;
export type RemovableStorage = Pick<StorageLike, 'removeItem'> & Partial<StorageLike>;

export function resolveStorage<T extends Pick<Storage, 'removeItem'>>(storage?: T | null): T | Storage | null {
  if (storage) return storage;
  try {
    return globalThis.localStorage ?? null;
  } catch {
    // 浏览器禁用站点存储时，读取 localStorage 属性本身就可能抛错。
    return null;
  }
}

/** 浏览器只在 HTTPS 或 localhost 下提供 crypto.randomUUID；局域网 HTTP 访问时自行生成 v4 UUID。 */
export function createUuid(): string {
  if (typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0'))
    .join('')
    .replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, '$1-$2-$3-$4-$5');
}

/** 内容还没读到时直接传 Promise：Safari 只认点击当时发起的写入，读完再写会被拒绝。 */
export async function copyToClipboard(content: string | Promise<string>): Promise<void> {
  if (typeof content !== 'string' && typeof ClipboardItem === 'function' && navigator.clipboard?.write) {
    const blob = content.then((text) => new Blob([text], { type: 'text/plain' }));
    // 没读到内容时写入也会失败，这样抛出的是没读到的原因。
    await Promise.all([content, navigator.clipboard.write([new ClipboardItem({ 'text/plain': blob })])]);
    return;
  }
  const text = await content;
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const focused = document.activeElement;
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  textarea.style.left = '-9999px';
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  const copied = document.execCommand('copy');
  document.body.removeChild(textarea);
  if (focused instanceof HTMLElement) focused.focus();
  if (!copied) throw new Error('复制失败，请手动复制');
}
