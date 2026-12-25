import { requestCanRetry } from '../proxy-core/logicalRequestLifecycle.js';
import {
  isModelUnsupportedErrorMessage,
  matchesAnyFailurePattern,
  NON_RETRYABLE_REQUEST_PATTERNS,
  PROTOCOL_ENDPOINT_FAILURE_PATTERNS,
  RETRYABLE_TIMEOUT_PATTERNS,
} from '../proxy-core/orchestration/failureVocabulary.js';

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

export function shouldRetryProxyRequest(status: number, upstreamErrorText?: string | null): boolean {
  if (!requestCanRetry()) return false;
  if (status >= 500) return true;
  if (status === 408 || status === 409 || status === 425 || status === 429) return true;
  if (status === 401 || status === 403) return true;
  if (isModelUnsupportedErrorMessage(upstreamErrorText)) return true;
  if (matchesAnyFailurePattern(NON_RETRYABLE_REQUEST_PATTERNS, upstreamErrorText)) return false;
  if (matchesAnyFailurePattern(RETRYABLE_CHANNEL_LOCAL_PATTERNS, upstreamErrorText)) return true;
  if (status === 400 || status === 404 || status === 422) return false;
  return false;
}

export function shouldAbortSameSiteEndpointFallback(status: number, upstreamErrorText?: string | null): boolean {
  if (!requestCanRetry()) return true;
  if (status < 500 && status !== 408 && status !== 429) {
    return false;
  }
  return matchesAnyFailurePattern(SAME_SITE_ENDPOINT_ABORT_PATTERNS, upstreamErrorText);
}
