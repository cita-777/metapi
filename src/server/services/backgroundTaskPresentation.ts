import type { BackgroundTaskSnapshot } from '../../shared/backgroundTaskEvents.js';
import { errorMessage } from '../shared/errors.js';
import { isCredentialHeader } from '../shared/headers.js';

type Result = BackgroundTaskSnapshot['result'];

// 面板令牌可嵌在任意报错文本中，不能只对整段文字做等值校验。
const credentialValue = /nap_[0-9A-Za-z]{43}|\bbearer\s+\S|\b(?:sk-|sess-|AIza)[\w.-]/i;
const credentialAssignment = /(?:\b(?:auth(?:orization)?|(?:api)?key|(?:access|refresh|auth|jwt)?token|jwt|password|passwd|secret|cookie|session(?:[- ]?id)?|credentials?)(?:[- ]?(?:header|value))?|密钥|令牌)['"]?\s*[:=：]/i;
const diagnosticPayload = /:\/\/|failed query:|params:/i;

function isSensitiveText(text: string): boolean {
  if (credentialValue.test(text) || diagnosticPayload.test(text)) return true;
  // 同一段里的 eyJ 前缀共享结束位置。先匹配完整段再检查点号，缺少点号时也只扫描一次。
  for (const match of text.matchAll(/\beyJ[\w-]+/gi)) {
    const end = match.index + match[0].length;
    if (text[end] === '.' && /[\w.-]/.test(text.charAt(end + 1))) return true;
  }
  // Authorization 头由下方的赋值规则覆盖。单独出现的 Basic 也可能是套餐名，只遮住编码后的用户名和口令。
  for (const [, encoded] of text.matchAll(/\bbasic\s+([a-z0-9+/]+={0,2})/gi)) {
    if (Buffer.from(encoded, 'base64').includes(':')) return true;
  }
  if (!/[:=：]/.test(text)) return false;
  // 先按完整词匹配大小写混用的头，再拆驼峰字段，避免误遮 tokenId、syncedTokenCount 和 Unauthorized。
  const words = text.replaceAll('_', ' ');
  return credentialAssignment.test(words) || credentialAssignment.test(words.replace(/(?<=[a-z0-9])(?=[A-Z])/g, ' '));
}

export function taskDisplayText(text: string): string {
  return isSensitiveText(text) ? '敏感内容已隐藏' : text;
}

export function taskErrorText(error: unknown): string {
  // 数据库错误常含完整 SQL 和参数，任意抛出对象也不能直接序列化。
  const message = typeof error === 'string' ? error : errorMessage(error, '未知错误');
  return taskDisplayText(message.trim() || '未知错误');
}

function isPrivateField(key: string, value: unknown): boolean {
  if (isSensitiveText(key) || /^(?:auth|sql|stack|__proto__|constructor|prototype)$/i.test(key)) return true;
  const name = key.replace(/[^a-z0-9]/gi, '');
  // 同步回执中的标记、计数、ID 和状态可以展示，但不能按字段名放行任意嵌套内容。
  if (typeof value === 'boolean' || value === null) return false;
  if (typeof value === 'number' && /(?:id|count|scanned|total|tokens|keys)$/i.test(name)) return false;
  if (Array.isArray(value) && /(?:token|key|credential)ids$/i.test(name) && value.every(Number.isSafeInteger)) return false;
  if (typeof value === 'string' && /(?:token|key|credential)(?:status|state|type)$/i.test(name)) return false;
  if (typeof value === 'string' && ['candidateKey', 'lastResolvedCandidateKey', 'lastNotifiedCandidateKey'].includes(key)) return false;
  return isCredentialHeader(key)
    || /(?:passwd|password|cookie|authorization|authheader|session|token|jwt|secret|key|credential)/i.test(name)
    || /(?:headers|url|body|params|extraconfig)$/i.test(name);
}

function copyResult(value: unknown, seen: WeakSet<object>): Result {
  if (typeof value === 'string') return taskDisplayText(value);
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (!value || typeof value !== 'object' || seen.has(value)) return null;

  seen.add(value);
  const result = Array.isArray(value)
    ? Array.from(value, item => copyResult(item, seen))
    : Object.fromEntries(Object.entries(value)
      .filter(([key, item]) => item !== undefined && !isPrivateField(key, item))
      .map(([key, item]) => [key, copyResult(item, seen)]));
  seen.delete(value);
  Object.freeze(result);
  return result;
}

// 隔离执行器和监听器持有的引用，确保终态发布后结果也不会被改写。
export function taskDisplayResult(value: unknown): Result {
  try {
    return copyResult(value, new WeakSet());
  } catch {
    return null;
  }
}
