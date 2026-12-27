import { requestCanRetry } from '../proxy-core/logicalRequestLifecycle.js';
import {
  isApiKeyRejectionResponse,
  isModelUnsupportedErrorMessage,
  matchesAnyFailurePattern,
  NON_RETRYABLE_REQUEST_PATTERNS,
  PROTOCOL_ENDPOINT_FAILURE_PATTERNS,
  RETRYABLE_TIMEOUT_PATTERNS,
} from '../proxy-core/orchestration/failureVocabulary.js';
import { asRecord, parseRecordOrEmpty } from '../shared/values.js';

export { RETRYABLE_TIMEOUT_PATTERNS };

const RETRYABLE_CHANNEL_LOCAL_PATTERNS: RegExp[] = [
  ...PROTOCOL_ENDPOINT_FAILURE_PATTERNS,
  /invalid\s+api\s+key/i,
  /invalid\s+access\s+token/i,
  /forbidden/i,
  /rate\s+limit/i,
  /quota/i,
  /bad\s+gateway/i,
  /gateway\s+time-?out/i,
  /service\s+unavailable/i,
  /cpu\s+overloaded/i,
  ...RETRYABLE_TIMEOUT_PATTERNS,
];

const SAME_SITE_ENDPOINT_ABORT_PATTERNS: RegExp[] = [
  /\b429\b/i,
  /too\s+many\s+requests/i,
  /rate\s+limit/i,
  /quota(?:\s+exceeded)?/i,
  /bad\s+gateway/i,
  /gateway\s+time-?out/i,
  /service\s+unavailable/i,
  /temporar(?:y|ily)\s+unavailable/i,
  /cpu\s+overloaded/i,
  /connection\s+reset/i,
  /connection\s+refused/i,
  /econnreset/i,
  /econnrefused/i,
  ...RETRYABLE_TIMEOUT_PATTERNS,
];

function isRetryableProxyFailure(status: number, upstreamErrorText?: string | null): boolean {
  if (status >= 500) return true;
  if (status === 408 || status === 409 || status === 425 || status === 429) return true;
  if (status === 401 || status === 403) return true;
  if (isModelUnsupportedErrorMessage(upstreamErrorText)) return true;
  if (matchesAnyFailurePattern(NON_RETRYABLE_REQUEST_PATTERNS, upstreamErrorText)) return false;
  return matchesAnyFailurePattern(RETRYABLE_CHANNEL_LOCAL_PATTERNS, upstreamErrorText);
}

export function shouldRetryProxyRequest(status: number, upstreamErrorText?: string | null): boolean {
  return requestCanRetry() && isRetryableProxyFailure(status, upstreamErrorText);
}

/** 请求终止和路径不存在同样可能禁止重试，不能据此判定为参数错误。 */
export function isProxyRequestParameterError(status: number, upstreamErrorText: string): boolean {
  if (status !== 400 && status !== 422) return false;
  // Gemini 的地区或计费前置条件由当前通道决定。
  if (status === 400 && asRecord(parseRecordOrEmpty(upstreamErrorText).error)?.status === 'FAILED_PRECONDITION') return false;
  return !isApiKeyRejectionResponse(status, upstreamErrorText)
    && !isRetryableProxyFailure(status, upstreamErrorText);
}

export function shouldAbortSameSiteEndpointFallback(status: number, upstreamErrorText?: string | null): boolean {
  if (!requestCanRetry()) return true;
  if (status < 500 && status !== 408 && status !== 429) {
    return false;
  }
  return matchesAnyFailurePattern(SAME_SITE_ENDPOINT_ABORT_PATTERNS, upstreamErrorText);
}
