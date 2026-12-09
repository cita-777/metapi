export type StorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;
export type RemovableStorage = Pick<StorageLike, 'removeItem'> & Partial<StorageLike>;

export function resolveStorage<T extends Pick<Storage, 'removeItem'>>(storage?: T | null): T | Storage | null {
  if (storage) return storage;
  if (typeof localStorage !== 'undefined') return localStorage;
  return null;
}

export async function copyToClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  textarea.style.left = '-9999px';
  document.body.appendChild(textarea);
  textarea.focus();
  textarea.select();
  document.execCommand('copy');
  document.body.removeChild(textarea);
}
