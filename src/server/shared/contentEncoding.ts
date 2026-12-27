import { createBrotliDecompress, createGunzip, createInflate, createZstdDecompress } from 'node:zlib';

export function getContentEncodings(contentEncoding: string | null): string[] {
  if (!contentEncoding) return [];
  return contentEncoding
    .split(',')
    .map((encoding) => encoding.trim().toLowerCase())
    .filter(Boolean);
}

export function getContentDecoder(encoding: string) {
  switch (encoding) {
    case 'zstd': return createZstdDecompress;
    case 'br': return createBrotliDecompress;
    case 'gzip':
    case 'x-gzip': return createGunzip;
    case 'deflate': return createInflate;
    default: return undefined;
  }
}
