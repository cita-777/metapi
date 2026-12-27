// 重试分类、路由健康分类与端点回退错误选择共用的失败词汇表。
export const MODEL_UNSUPPORTED_PATTERNS: RegExp[] = [
  /当前\s*api\s*不支持所选模型/i,
  /不支持所选模型/i,
  /不支持.*模型/i,
  /模型.*不支持/i,
  /模型.*不存在/i,
  /(?:不存在|找不到|未找到).*模型/i,
  /unsupported\s+model/i,
  /model\s+not\s+supported/i,
  /does\s+not\s+support(?:\s+the)?\s+model/i,
  /model.*does\s+not\s+exist/i,
  /no\s+such\s+model/i,
  /unknown\s+model/i,
  /unknown\s+provider\s+for\s+model/i,
  /invalid\s+model/i,
  /model[_\s-]?not[_\s-]?found/i,
  /\bmodel\b[^/\n]{0,40}\bnot\s+found/i,
  // 带斜杠的模型名（如 org/llama-3）必须紧跟在 model 后面；/v1/... 与 v1/... 仍是路径。
  /\bmodel\s{0,4}[:=]?\s{0,4}\\?["'`]?(?!v\d+[a-z0-9]*\/)[\w.@:+-]{1,100}(?:\/[\w.@:+-]{1,100}){1,5}\\?["'`]?\s+(?:(?:is|was)\s+)?not\s+found/i,
  /\bmodels\/[^\s:]+(?:\s+is)?\s+not\s+found/i,
  /you\s+do\s+not\s+have\s+access\s+to\s+the\s+model/i,
];

export const PROTOCOL_ENDPOINT_FAILURE_PATTERNS: RegExp[] = [
  /unsupported\s+legacy\s+protocol/i,
  /please\s+use\s+\/v1\/responses/i,
  /please\s+use\s+\/v1\/messages/i,
  /please\s+use\s+\/v1\/chat\/completions/i,
  /does\s+not\s+allow\s+\/v1\/[a-z0-9/_:-]+\s+dispatch/i,
  /endpoint[_\s-]?not[_\s-]?found/i,
  /unsupported\s+endpoint/i,
  /unsupported\s+path/i,
  /unknown\s+endpoint/i,
  /unrecognized\s+request\s+url/i,
  /no\s+route\s+matched/i,
];

export const RETRYABLE_TIMEOUT_PATTERNS: RegExp[] = [
  /(request timed out|connection timed out|read timeout|first byte timeout|\btimed out\b)/i,
];

export const NON_RETRYABLE_REQUEST_PATTERNS: RegExp[] = [
  /invalid\s+request\s+body/i,
  /validation/i,
  /missing\s+required/i,
  /required\s+parameter/i,
  /unknown\s+parameter/i,
  /unrecognized\s+(field|key|parameter)/i,
  /malformed/i,
  /invalid\s+json/i,
  /cannot\s+parse/i,
  /unsupported\s+media\s+type/i,
];

export function matchesAnyFailurePattern(patterns: RegExp[], rawMessage?: string | null): boolean {
  const text = (rawMessage || '').trim();
  if (!text) return false;
  return patterns.some((pattern) => pattern.test(text));
}

export function isModelUnsupportedErrorMessage(rawMessage?: string | null): boolean {
  return matchesAnyFailurePattern(MODEL_UNSUPPORTED_PATTERNS, rawMessage);
}

export function isProtocolEndpointFailureMessage(rawMessage?: string | null): boolean {
  return matchesAnyFailurePattern(PROTOCOL_ENDPOINT_FAILURE_PATTERNS, rawMessage);
}

export function isApiKeyRejectionResponse(status: number, body: string): boolean {
  return status === 401 || status === 403 || (status === 400 && body.includes('API_KEY_INVALID'));
}
