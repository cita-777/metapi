const DOCUMENT_TYPES = {
  '.pdf': 'application/pdf',
  '.txt': 'text/plain',
  '.md': 'text/markdown',
  '.markdown': 'text/markdown',
  '.json': 'application/json',
};
const DOCUMENT_MIME_TYPES = new Set(Object.values(DOCUMENT_TYPES));
const MIME_BY_EXTENSION = {
  ...DOCUMENT_TYPES,
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.svg': 'image/svg+xml',
  '.avif': 'image/avif',
  '.bmp': 'image/bmp',
  '.wav': 'audio/wav',
  '.mp3': 'audio/mpeg',
  '.m4a': 'audio/mp4',
  '.ogg': 'audio/ogg',
  '.aac': 'audio/aac',
  '.flac': 'audio/flac',
  '.weba': 'audio/webm',
};

function normalizeMimeType(value) {
  return (value || '').split(';', 1)[0].trim().toLowerCase();
}

export function resolveConversationFileMimeType(mimeType, filename) {
  const type = normalizeMimeType(mimeType);
  if (type && type !== 'application/octet-stream' && type !== 'binary/octet-stream') return type;

  const name = (filename || '').trim().toLowerCase();
  const dot = name.lastIndexOf('.');
  const extension = dot < 0 ? '' : name.slice(dot);
  return MIME_BY_EXTENSION[extension] ?? 'application/octet-stream';
}

function supportedKind(type) {
  if (type.startsWith('image/')) return 'image';
  if (type.startsWith('audio/')) return 'audio';
  if (DOCUMENT_MIME_TYPES.has(type)) return 'document';
  return 'unknown';
}

export function classifyConversationFileMimeType(mimeType) {
  // 选路时，图片和音频以外的文件走文档通道。上传校验仍拒绝未知类型。
  const kind = supportedKind(normalizeMimeType(mimeType));
  return kind === 'unknown' ? 'document' : kind;
}

export function detectConversationFileKind(file) {
  return supportedKind(resolveConversationFileMimeType(file?.mimeType, file?.filename));
}

export function isSupportedConversationFileMimeType(mimeType) {
  return supportedKind(normalizeMimeType(mimeType)) !== 'unknown';
}

export function buildConversationAcceptList(input) {
  const parts = [];
  if (input.document) parts.push(...Object.keys(DOCUMENT_TYPES));
  if (input.image) parts.push('image/*');
  if (input.audio) parts.push('audio/*');
  return parts.join(',');
}
