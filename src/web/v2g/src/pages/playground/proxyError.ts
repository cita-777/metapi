/** 代理返回的错误是给下游客户端看的英文，在管理端换成中文，并去掉内部标记。上游自己的说明原样保留。 */
export function proxyErrorText(message: string): string {
  const text = message.replace(/^\[upstream:[^\]]*\]\s*/, '');
  if (/^No available channels/i.test(text)) return '这个模型现在没有可用的通道';
  return text
    .replace(
      /^Upstream returned HTTP (\d+)(:\s*)?/,
      (_match, status: string, rest?: string) => `上游返回 HTTP ${status}${rest ? '：' : ''}`,
    )
    .replace(
      /^Upstream request failed(:\s*)?/,
      (_match, rest?: string) => `请求上游失败${rest ? '：' : ''}`,
    );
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
