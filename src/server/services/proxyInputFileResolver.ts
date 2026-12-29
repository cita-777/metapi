import { asTrimmedString, isRecord, cloneJsonValue } from '../shared/values.js';
import type { ProxyResourceOwner } from '../middleware/auth.js';
import { getProxyFileByPublicIdForOwner, LOCAL_PROXY_FILE_ID_PREFIX } from './proxyFileStore.js';
import { toChatImage } from '../transformers/canonical/images.js';
import { cloneChatContentBlock } from '../transformers/canonical/toolResults.js';
import { ensureBase64DataUrl } from '../transformers/shared/inputFile.js';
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
type FileSource = {
  filename: string;
  mimeType: string;
  fileId: string;
  fileData: string;
};

function readFileSource(item: unknown): FileSource | null {
  if (!isRecord(item)) return null;
  const type = asTrimmedString(item.type).toLowerCase();
  if (type !== 'file' && type !== 'input_file') return null;

  const source = type === 'file' && isRecord(item.file) ? item.file : item;
  const fileId = asTrimmedString(source.file_id ?? item.file_id);
  const fileData = asTrimmedString(source.file_data ?? item.file_data);
  if (!fileData && !fileId.startsWith(LOCAL_PROXY_FILE_ID_PREFIX)) return null;

  return {
    fileId,
    filename: asTrimmedString(source.filename ?? item.filename),
    mimeType: asTrimmedString(source.mime_type ?? source.mimeType ?? item.mime_type ?? item.mimeType),
    fileData,
  };
}

function checkedMimeType(value: string, filename: string) {
  const mimeType = resolveConversationFileMimeType(value, filename);
  if (!isSupportedConversationFileMimeType(mimeType)) {
    throw new ProxyInputFileResolutionError(400, `unsupported file mime type: ${mimeType}`);
  }
  return mimeType;
}

async function resolveFile(source: FileSource, owner: ProxyResourceOwner) {
  if (source.fileData) {
    const filename = source.filename || 'upload.bin';
    return {
      fileId: source.fileId,
      filename,
      fileData: source.fileData,
      mimeType: checkedMimeType(source.mimeType, filename),
    };
  }

  const stored = await getProxyFileByPublicIdForOwner(source.fileId, owner);
  if (!stored) {
    throw new ProxyInputFileResolutionError(404, `file not found: ${source.fileId}`, 'not_found_error');
  }
  return {
    filename: source.filename || stored.filename,
    fileData: stored.contentBase64,
    mimeType: checkedMimeType(source.mimeType || stored.mimeType, stored.filename),
  };
}

async function resolveBlock(source: FileSource, owner: ProxyResourceOwner, protocol: FileProtocol) {
  const { fileId, filename, fileData, mimeType } = await resolveFile(source, owner);
  if (mimeType.startsWith('image/')) {
    return protocol === 'chat'
      ? toChatImage({ type: 'image', url: ensureBase64DataUrl(fileData, mimeType) })
      : { type: 'input_image', image_url: `data:${mimeType};base64,${fileData}` };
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
    file: { ...(fileId ? { file_id: fileId } : {}), filename, file_data: fileData, mime_type: mimeType },
  };
}

async function resolveMessage(message: unknown, owner: ProxyResourceOwner, protocol: FileProtocol) {
  if (!isRecord(message)) return cloneJsonValue(message);
  if (protocol === 'responses') {
    const source = readFileSource(message);
    if (source) return resolveBlock(source, owner, protocol);
  }

  const { content, ...fields } = message;
  if (Array.isArray(content)) {
    const parts = await Promise.all(content.map((item) => {
      const source = readFileSource(item);
      if (source) return resolveBlock(source, owner, protocol);
      return protocol === 'chat' && isRecord(item) ? cloneChatContentBlock(item) : cloneJsonValue(item);
    }));
    return { ...cloneJsonValue(fields), content: parts };
  }

  const source = readFileSource(content);
  if (!source) return cloneJsonValue(message);
  return { ...cloneJsonValue(fields), content: [await resolveBlock(source, owner, protocol)] };
}

export async function resolveOpenAiBodyInputFiles(
  body: Record<string, unknown>,
  owner: ProxyResourceOwner,
): Promise<Record<string, unknown>> {
  const { messages, ...fields } = body;
  if (!Array.isArray(messages)) return cloneJsonValue(body);
  return {
    ...cloneJsonValue(fields),
    messages: await Promise.all(messages.map((item) => resolveMessage(item, owner, 'chat'))),
  };
}

export async function resolveResponsesBodyInputFiles(
  body: Record<string, unknown>,
  owner: ProxyResourceOwner,
): Promise<Record<string, unknown>> {
  const { input, ...fields } = body;
  if (!Array.isArray(input) && !isRecord(input)) return cloneJsonValue(body);
  return {
    ...cloneJsonValue(fields),
    input: Array.isArray(input)
      ? await Promise.all(input.map((item) => resolveMessage(item, owner, 'responses')))
      : await resolveMessage(input, owner, 'responses'),
  };
}
