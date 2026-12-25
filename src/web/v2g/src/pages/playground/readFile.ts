import type { ProxyTestMultipartFile } from '../../../../api';

export function readPlaygroundFile(file: File): Promise<Omit<ProxyTestMultipartFile, 'field'>> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error ?? new Error('读取附件失败'));
    reader.onload = () =>
      resolve({
        name: file.name,
        mimeType: file.type || 'application/octet-stream',
        dataUrl: String(reader.result),
      });
    reader.readAsDataURL(file);
  });
}
