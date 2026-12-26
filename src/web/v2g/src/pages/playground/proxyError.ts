import { formatErrorText } from '../../../../domain/errorMessage';
import type { Language } from '../../../../i18n';

/** 代理返回的错误是给下游客户端看的英文，按当前界面语言转换并去掉内部标记。 */
export function proxyErrorText(
  message: string,
  language: Language = 'zh',
  translate?: (text: string) => string,
): string {
  return formatErrorText(message, { language, translate });
}

/** 错误可能是一句话，也可能是带 message 的对象，或者再包一层 error。 */
export function errorMessage(value: unknown): string {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') {
    if ('message' in value && typeof value.message === 'string') return value.message;
    if ('error' in value && value.error) return errorMessage(value.error);
  }
  return JSON.stringify(value) ?? '请求失败';
}
