import { isCredentialHeader } from '../shared/headers.js';
import type { BackgroundTaskSnapshot } from './shared/backgroundTaskEvents.js';

type Result = BackgroundTaskSnapshot['result'];

const credentialValue = /\b(?:bearer|basic)\s+\S|\b(?:sk-|sess-|eyJ[\w-]+\.|AIza)[\w.-]+/i;
const credentialAssignment = /(?:authorization|key|token(?:[-_ ]?value)?|password|passwd|secret|cookie|session(?:[-_ ]?id)?|credential|密钥|令牌)['"]?\s*[:=：]/i;
const diagnosticPayload = /:\/\/|failed query:|params:/i;

function isSensitiveText(text: string): boolean {
  return credentialValue.test(text) || credentialAssignment.test(text) || diagnosticPayload.test(text);
}

export function taskDisplayText(text: string): string {
  return isSensitiveText(text) ? '敏感内容已隐藏' : text;
}

export function taskErrorText(error: unknown): string {
  // 数据库错误常含完整 SQL 和参数，任意抛出对象也不能直接序列化。
  const message = error instanceof Error ? error.message : error;
  return typeof message === 'string' && message.trim() ? taskDisplayText(message.trim()) : '未知错误';
}

function isPrivateField(key: string, value: unknown): boolean {
  if (isSensitiveText(key) || /^(?:auth|sql|stack|__proto__|constructor|prototype)$/i.test(key)) return true;
  // 例如 discoveredApiToken / discoveredByCredential 是业务标记。
  if (typeof value === 'boolean') return false;
  const name = key.replace(/[_-]/g, '');
  return isCredentialHeader(key)
    || /(?:keys?|tokens?|secret|password|cookie|session(?:id)?|credentials?|authorization|headers|url|body|params|extraconfig)$/i.test(name)
    || /(?:apiKey|accessToken|refreshToken|tokenValue|privateKey|sessionCookie|clientSecret)/i.test(name);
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
