import { isRecord, cloneJsonValue } from '../shared/values.js';
import type { ProxyResourceOwner } from '../middleware/auth.js';
import { getProxyFileByPublicIdForOwner, LOCAL_PROXY_FILE_ID_PREFIX } from './proxyFileStore.js';
import { toChatImage } from '../transformers/canonical/images.js';
import { cloneChatContentBlock } from '../transformers/canonical/toolResults.js';
import {
  ensureBase64DataUrl,
  normalizeInputFileBlock,
  splitBase64DataUrl,
  toOpenAiChatFileBlock,
  toResponsesInputFileBlock,
} from '../transformers/shared/inputFile.js';
import {
  isSupportedConversationFileMimeType,
  resolveConversationFileMimeType,
} from '../../shared/conversationFileTypes.js';

function audioFormatFromMimeType(mimeType: string, filename: string): string {
  const normalized = mimeType.toLowerCase();
  if (normalized === 'audio/mpeg') return 'mp3';
  if (normalized === 'audio/wav' || normalized === 'audio/x-wav') return 'wav';
  if (normalized === 'audio/mp4' || normalized === 'audio/x-m4a') return 'm4a';
  if (normalized === 'audio/ogg') return 'ogg';
  if (normalized === 'audio/flac') return 'flac';
  if (normalized === 'audio/aac') return 'aac';
  if (normalized === 'audio/webm') return 'webm';
  const extension = filename.split('.').pop()?.trim().toLowerCase();
  return extension || 'mp3';
}

export class ProxyInputFileResolutionError extends Error {
  statusCode: number;
  payload: unknown;

  constructor(statusCode: number, message: string, type = 'invalid_request_error') {
    super(message);
    this.name = 'ProxyInputFileResolutionError';
    this.statusCode = statusCode;
    this.payload = {
      error: {
        message,
        type,
      },
    };
  }
}

type FileProtocol = 'chat' | 'responses';

async function resolveBlock(item: unknown, owner: ProxyResourceOwner, protocol: FileProtocol) {
  if (!isRecord(item)) return null;
  const file = normalizeInputFileBlock(item);
  if (!file) return null;

  let filename: string;
  let fileData: string;
  let mimeType: string;
  if (file.fileData) {
    filename = file.filename || 'upload.bin';
    fileData = splitBase64DataUrl(file.fileData)?.data ?? file.fileData;
    mimeType = resolveConversationFileMimeType(file.mimeType, filename);
  } else if (file.fileId?.startsWith(LOCAL_PROXY_FILE_ID_PREFIX)) {
    const stored = await getProxyFileByPublicIdForOwner(file.fileId, owner);
    if (!stored) {
      throw new ProxyInputFileResolutionError(404, `file not found: ${file.fileId}`, 'not_found_error');
    }
    filename = file.filename || stored.filename;
    fileData = stored.contentBase64;
    mimeType = resolveConversationFileMimeType(file.mimeType || stored.mimeType, stored.filename);
  } else if (file.fileUrl && ('file_id' in item || (isRecord(item.file) && 'file_id' in item.file))) {
    return protocol === 'chat' ? toOpenAiChatFileBlock(file) : toResponsesInputFileBlock(file);
  } else {
    // 上游 ID 和单独的文件地址按原协议透传。
    return null;
  }

  if (!isSupportedConversationFileMimeType(mimeType)) {
    throw new ProxyInputFileResolutionError(400, `unsupported file mime type: ${mimeType}`);
  }
  if (mimeType.startsWith('image/')) {
    const url = ensureBase64DataUrl(fileData, mimeType);
    return protocol === 'chat' ? toChatImage({ type: 'image', url }) : { type: 'input_image', image_url: url };
  }
  if (mimeType.startsWith('audio/')) {
    return {
      type: 'input_audio',
      input_audio: { data: fileData, format: audioFormatFromMimeType(mimeType, filename) },
    };
  }
  if (protocol === 'responses') {
    return { type: 'input_file', filename, file_data: ensureBase64DataUrl(fileData, mimeType) };
  }
  return {
    type: 'file',
    file: { filename, file_data: fileData, mime_type: mimeType },
  };
}

async function resolveContent(content: unknown, owner: ProxyResourceOwner, protocol: FileProtocol) {
  if (!Array.isArray(content)) {
    const block = await resolveBlock(content, owner, protocol);
    return block ? [block] : null;
  }
  return Promise.all(content.map(async (item: unknown) => {
    const block = await resolveBlock(item, owner, protocol);
    if (block) return block;
    if (protocol === 'responses') return item;
    return isRecord(item) ? cloneChatContentBlock(item) : cloneJsonValue(item);
  }));
}

export async function resolveOpenAiBodyInputFiles(
  body: Record<string, unknown>,
  owner: ProxyResourceOwner,
): Promise<Record<string, unknown>> {
  const { messages, ...fields } = body;
  if (!Array.isArray(messages)) return cloneJsonValue(body);
  const resolved = await Promise.all(messages.map(async (message: unknown) => {
    if (!isRecord(message)) return cloneJsonValue(message);
    const { content, ...rest } = message;
    const parts = await resolveContent(content, owner, 'chat');
    return parts ? { ...cloneJsonValue(rest), content: parts } : cloneJsonValue(message);
  }));
  return { ...cloneJsonValue(fields), messages: resolved };
}

// WebSocket 的续接失败时也可能用本地历史重发。含有本地文件的轮次统一交给带所有者校验的 HTTP 流程。
export function hasLocalResponsesFile(input: unknown[]): boolean {
  const local = (part: unknown) => isRecord(part)
    && normalizeInputFileBlock(part)?.fileId?.startsWith(LOCAL_PROXY_FILE_ID_PREFIX);
  return input.some((item) => isRecord(item) && (
    local(item) || (Array.isArray(item.content) ? item.content.some(local) : local(item.content))
  ));
}

export async function resolveResponsesBodyInputFiles(
  body: Record<string, unknown>,
  owner: ProxyResourceOwner,
): Promise<Record<string, unknown>> {
  // Responses 会比较原请求字节。只在副本上替换原位置，保留 input 和 content 的字段顺序。
  const next = cloneJsonValue(body);
  async function resolveItem(item: unknown) {
    if (!isRecord(item)) return item;
    const block = await resolveBlock(item, owner, 'responses');
    if (block) return block;
    const parts = await resolveContent(item.content, owner, 'responses');
    if (parts) item.content = parts;
    return item;
  }
  if (Array.isArray(next.input)) next.input = await Promise.all(next.input.map(resolveItem));
  else if (isRecord(next.input)) next.input = await resolveItem(next.input);
  return next;
}
