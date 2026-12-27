import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { isRecord } from '../shared/values.js';
import { fetch, type RequestInit as UndiciRequestInit } from 'undici';
import { isCheckinUserMismatch, isTokenExpiredError } from './alertRules.js';

export const INVALID_ACCESS_TOKEN = '访问令牌无效或已过期';
const verificationFailures = {
  'needs-user-id': { needsUserId: true, message: '该站点需要填写用户 ID，请补充站点用户 ID 后重试' },
  'invalid-user-id': { invalidUserId: true, message: '填写的用户 ID 与当前令牌不匹配，请核对站点用户 ID' },
  'invalid-access-token': { message: INVALID_ACCESS_TOKEN },
  'shield-blocked': { shieldBlocked: true, message: '该站点开启了反爬验证，请在目标站点创建 API Key 后导入' },
} as const;

export type AccountVerificationFailureReason = keyof typeof verificationFailures | null;

/** 仅传递已确认的固定原因，验证和写入接口各自保留原来的 HTTP 状态码。 */
export class AccountVerificationError extends Error {
  constructor(readonly reason: NonNullable<AccountVerificationFailureReason>) {
    super(verificationFailures[reason].message);
  }

  get response() {
    return { success: false, ...verificationFailures[this.reason] };
  }
}

export function isVerificationTimeoutError(error: unknown): boolean {
  const name = isRecord(error) ? error.name : '';
  const message = isRecord(error) ? error.message : error;
  return /timeout|timed out|abort|超时/i.test(`${name} ${message}`);
}

export interface AccountVerificationDiagnosticResponse {
  text(): Promise<string>;
  headers: {
    get(name: string): string | null;
  };
  status?: number;
}

export type AccountVerificationFetch = (
  url: string,
  init: UndiciRequestInit,
) => Promise<AccountVerificationDiagnosticResponse>;

export type AccountVerificationRequestInitFactory = (
  headers: Record<string, string>,
  signal: AbortSignal,
) => UndiciRequestInit;

export interface AccountVerificationDiagnosticOptions {
  /** A single, already selected panel/API base URL. */
  baseUrl: string;
  accessToken: string;
  platformUserId?: number;
  skipRawShieldDetection?: boolean;
  /** 仅 Session 验证可根据个人资料接口判定访问令牌失效。 */
  reportInvalidAccessToken?: boolean;
  timeoutMs?: number;
  requestInit?: AccountVerificationRequestInitFactory;
  /** Injectable for deterministic service tests; production uses undici. */
  fetchImpl?: AccountVerificationFetch;
}

export interface AccountVerificationDiagnosticResult {
  reason: AccountVerificationFailureReason;
  /** True when at least one request returned a response object. */
  sawResponse: boolean;
  /** True when one or more candidate requests failed before a response. */
  sawNetworkError: boolean;
  /** Last observed HTTP status, if a response supplied one. */
  status: number | null;
  /** Base URL selected by the caller for the probe. */
  endpoint: string | null;
  /** All candidate requests failed without receiving a response. */
  timedOut: boolean;
  /** Whether retrying the diagnostic probe may produce a different result. */
  retryable: boolean;
}

const DEFAULT_DIAGNOSTIC_TIMEOUT_MS = 2_500;

export function resolveProfileFailureReason(
  message: string,
  hasProvidedUserId: boolean,
): AccountVerificationFailureReason {
  if (isTokenExpiredError({ message, inferStatusFromMessage: false })) return 'invalid-access-token';
  if (!/new-api-user|user[ _-]?id\b|用户\s*(?:ID|编号)/i.test(message)) return null;
  if (hasProvidedUserId && (isCheckinUserMismatch(message) || /invalid|wrong|无效|错误/i.test(message))) {
    return 'invalid-user-id';
  }
  return 'needs-user-id';
}

/**
 * Parse one `/api/user/self` response for a user-id or anti-bot diagnosis.
 * This is pure so all verification entry points share exactly the same rules.
 */
export function parseAccountVerificationFailureReason(
  bodyText: string,
  contentType: string,
  options: {
    hasProvidedUserId: boolean;
    skipRawShieldDetection?: boolean;
    reportInvalidAccessToken?: boolean;
  },
): AccountVerificationFailureReason {
  const normalizedContentType = contentType.toLowerCase();
  const skipRawShieldDetection = options.skipRawShieldDetection === true;

  if (
    !skipRawShieldDetection &&
    normalizedContentType.includes('text/html') &&
    /var\s+arg1\s*=|acw_sc__v2|cdn_sec_tc|<script/i.test(bodyText)
  ) {
    return 'shield-blocked';
  }

  try {
    const parsed: unknown = JSON.parse(bodyText);
    if (isRecord(parsed) && parsed.success === true) return null;
    const message = isRecord(parsed) && typeof parsed.message === 'string'
      ? parsed.message
      : '';
    const reason = resolveProfileFailureReason(message, options.hasProvidedUserId);
    if (reason && (reason !== 'invalid-access-token' || options.reportInvalidAccessToken)) return reason;
    if (
      !skipRawShieldDetection &&
      /shield|challenge|captcha|acw_sc__v2|arg1/i.test(message)
    ) {
      return 'shield-blocked';
    }
  } catch {
    // Non-JSON responses are only meaningful when they match the raw shield
    // signature above; otherwise the caller should retain the generic reason.
  }

  return null;
}

/**
 * Build the Bearer/Cookie candidates used by both preflight and post-failure
 * diagnostics. Ordering is part of the compatibility contract.
 */
export function buildAccountVerificationHeaderVariants(
  accessToken: string,
  platformUserId?: number,
): Array<Record<string, string>> {
  const hasProvidedUserId = platformUserId !== undefined;
  const candidates = new Set<string>();
  const raw = accessToken.startsWith('Bearer ')
    ? accessToken.slice(7).trim()
    : accessToken;
  if (raw) {
    if (raw.includes('=')) candidates.add(raw);
    candidates.add(`session=${raw}`);
    candidates.add(`token=${raw}`);
  }

  const userHeader: Record<string, string> = hasProvidedUserId ? { 'New-Api-User': String(platformUserId) } : {};
  const headerVariants: Array<Record<string, string>> = [
    {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
      ...userHeader,
    },
  ];

  for (const cookie of candidates) {
    headerVariants.push({
      Cookie: cookie,
      'Content-Type': 'application/json',
      'X-Requested-With': 'XMLHttpRequest',
      ...userHeader,
    });
  }

  return headerVariants;
}

function createEmptyResult(endpoint: string | null = null): AccountVerificationDiagnosticResult {
  return {
    reason: null,
    sawResponse: false,
    sawNetworkError: false,
    status: null,
    endpoint,
    timedOut: false,
    retryable: false,
  };
}

/**
 * Probe `/api/user/self` at one selected base URL and classify a verification failure.
 *
 * The service intentionally reports network/timeout state instead of throwing
 * it away. The existing route still maps only `reason`, preserving its public
 * response behavior while allowing callers/tests to distinguish a no-response
 * timeout from an ordinary unknown payload. Endpoint-pool selection remains in
 * the route adapter (`requireSiteApiBaseUrl`) so this owner stays protocol- and
 * database-independent.
 */
export async function diagnoseAccountVerificationFailure(
  options: AccountVerificationDiagnosticOptions,
): Promise<AccountVerificationDiagnosticResult> {
  const result = createEmptyResult();
  const hasProvidedUserId = options.platformUserId !== undefined;
  const timeoutMs = options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
    ? Math.max(1, Math.trunc(options.timeoutMs))
    : DEFAULT_DIAGNOSTIC_TIMEOUT_MS;

  const endpoint = options.baseUrl;
  result.endpoint = endpoint;
  const requestBaseUrl = stripTrailingSlashes(endpoint);
  const fetchImpl = options.fetchImpl ?? fetch;

  const headerVariants = buildAccountVerificationHeaderVariants(
    options.accessToken,
    options.platformUserId,
  );
  for (const headers of headerVariants) {
    try {
      const response = await fetchImpl(
        `${requestBaseUrl}/api/user/self`,
        options.requestInit
          ? options.requestInit(headers, AbortSignal.timeout(timeoutMs))
          : { headers, signal: AbortSignal.timeout(timeoutMs) },
      );
      result.sawResponse = true;
      result.status = typeof response.status === 'number' && Number.isFinite(response.status)
        ? response.status
        : null;
      const bodyText = await response.text();
      const contentType = response.headers.get('content-type') || '';
      const reason = parseAccountVerificationFailureReason(
        bodyText,
        contentType,
        {
          hasProvidedUserId,
          skipRawShieldDetection: options.skipRawShieldDetection,
          reportInvalidAccessToken: options.reportInvalidAccessToken,
        },
      );
      if (reason) {
        result.reason = reason;
        return result;
      }
    } catch {
      result.sawNetworkError = true;
    }
  }

  result.timedOut = result.sawNetworkError && !result.sawResponse;
  result.retryable = result.timedOut;
  return result;
}
