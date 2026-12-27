import { asTrimmedString, isRecord } from '../../shared/values.js';
import type { CanonicalImagePart } from './types.js';

// 两种 OpenAI 接口的 URL 和 detail 层级不同，消息和工具结果要使用相同的转换。
export function readOpenAiImage(item: Record<string, unknown>): CanonicalImagePart | null {
  const nested = isRecord(item.image_url) ? item.image_url : undefined;
  const url = asTrimmedString(item.image_url) || asTrimmedString(nested?.url)
    || asTrimmedString(nested?.image_url) || asTrimmedString(item.url);
  if (!url) return null;
  const detail = asTrimmedString(item.detail ?? nested?.detail);
  const mimeType = asTrimmedString(item.mime_type ?? item.media_type ?? nested?.mime_type);
  return { type: 'image', url, ...(detail ? { detail } : {}), ...(mimeType ? { mimeType } : {}) };
}

export function toChatImage(part: CanonicalImagePart) {
  return {
    type: 'image_url',
    image_url: { url: part.url ?? part.dataUrl, ...(part.detail ? { detail: part.detail } : {}) },
  };
}
