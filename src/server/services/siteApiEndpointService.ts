import { OpenRouterUrlError, resolveOpenRouterApiUrl, tryResolveOpenRouterApiUrl } from './platforms/openrouterUrl.js';
import { errorMessage, parseStatusFromFailureMessage } from '../shared/errors.js';
import { asc, eq } from 'drizzle-orm';
import { Headers, Response } from 'undici';
import { db, schema } from '../db/index.js';
import { RETRYABLE_TIMEOUT_PATTERNS } from './proxyRetryPolicy.js';
import { proxyChannelCoordinator, type ProxySiteLease } from './proxyChannelCoordinator.js';
import { copyObservedResponseMeta } from '../proxy-core/firstByteTimeout.js';
import { stripTrailingSlashes } from '../../shared/urlNormalization.js';
import { throwIfRequestTerminated } from '../proxy-core/logicalRequestLifecycle.js';

const RETRYABLE_STATUS_CODES = new Set([408, 429, 500, 502, 503, 504]);
const NON_RETRYABLE_STATUS_CODES = new Set([400, 401, 403, 404, 422]);
const NETWORK_FAILURE_PATTERNS = [
  /network error/i,
  /fetch failed/i,
  /socket hang up/i,
  /econnreset/i,
  /econnrefused/i,
  /enotfound/i,
  /ehostunreach/i,
  /ecanceled/i,
  ...RETRYABLE_TIMEOUT_PATTERNS,
];

const SITE_API_ENDPOINT_COOLDOWN_MS = 5 * 60 * 1000;

type SiteRow = typeof schema.sites.$inferSelect;
type SiteApiEndpointRow = typeof schema.siteApiEndpoints.$inferSelect;

export interface SiteApiEndpointTarget {
  kind: 'site-fallback' | 'endpoint';
  siteId: number;
  endpointId: number | null;
  baseUrl: string;
  configuredEndpointCount: number;
  endpoint: SiteApiEndpointRow | null;
}

export interface SiteApiEndpointFailureInput {
  status?: number | null;
  message?: string | null;
  error?: unknown;
}

interface SiteApiEndpointFailureDisposition {
  retryable: boolean;
  rotateToNextEndpoint: boolean;
  failureReason: string;
}

export interface RecordedSiteApiEndpointFailure extends SiteApiEndpointFailureDisposition {
  cooldownUntil: string | null;
}

export class SiteApiEndpointRequestError extends Error {
  readonly status: number | null;
  readonly rawErrText: string | null;
  readonly firstByteLatencyMs: number | null;
  readonly attemptTimedOut: boolean;
  readonly siteConcurrencyTimeout: boolean;
  readonly addressIndependent: boolean;
  /** 地址仍按实际故障记账，但本次请求已经发出，不能再换地址派发。 */
  readonly preventReplay: boolean;

  constructor(message: string, options?: {
    status?: number | null;
    rawErrText?: string | null;
    firstByteLatencyMs?: number | null;
    attemptTimedOut?: boolean;
    siteConcurrencyTimeout?: boolean;
    addressIndependent?: boolean;
    preventReplay?: boolean;
    cause?: unknown;
  }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'SiteApiEndpointRequestError';
    this.status = typeof options?.status === 'number' ? options.status : null;
    this.rawErrText = typeof options?.rawErrText === 'string' && options.rawErrText.trim()
      ? options.rawErrText
      : null;
    this.firstByteLatencyMs = typeof options?.firstByteLatencyMs === 'number' && Number.isFinite(options.firstByteLatencyMs)
      ? options.firstByteLatencyMs
      : null;
    this.siteConcurrencyTimeout = options?.siteConcurrencyTimeout === true;
    this.attemptTimedOut = options?.attemptTimedOut === true;
    this.addressIndependent = options?.addressIndependent === true;
    this.preventReplay = options?.preventReplay === true;
  }
}

function buildSiteConcurrencyBusyMessage(waitMs: number): string {
  return waitMs > 0
    ? `Site busy: waited ${waitMs}ms for an available concurrency slot`
    : 'Site busy: no concurrency slot available';
}

function isResponseLike(value: unknown): value is Response {
  return !!value
    && typeof value === 'object'
    && typeof (value as { body?: unknown }).body !== 'undefined'
    && typeof (value as { status?: unknown }).status === 'number';
}

function wrapResponseWithSiteLease(response: Response, lease: ProxySiteLease): Response {
  let released = false;
  const release = () => {
    if (released) return;
    released = true;
    lease.release();
  };

  if (!response.body || response.bodyUsed) {
    release();
    return response;
  }

  // 请求已完成，后续只根据真实的流读取进度续租，避免客户端停止读取后永久占用站点槽位。
  lease.pauseKeepalive();
  const reader = response.body.getReader();
  const wrappedBody = new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        const result = await reader.read();
        if (result.done) {
          release();
          controller.close();
          return;
        }
        lease.touch();
        controller.enqueue(result.value);
      } catch (error) {
        try {
          await reader.cancel(error);
        } catch {
          // 读取失败时尽力取消底层 reader，随后仍必须释放站点租约。
        } finally {
          release();
          controller.error(error);
        }
      }
    },
    async cancel(reason) {
      try {
        await reader.cancel(reason);
      } finally {
        release();
      }
    },
  });
  let wrappedBodyResponse: Response | null = null;
  const getWrappedBodyResponse = () => {
    if (!wrappedBodyResponse) {
      wrappedBodyResponse = new Response(wrappedBody, {
        status: response.status,
        statusText: response.statusText,
        headers: new Headers(response.headers),
      });
    }
    return wrappedBodyResponse;
  };

  const wrappedResponse = new Proxy(response, {
    get(target, property, receiver) {
      if (property === 'body') return wrappedBody;
      if (property === 'text' || property === 'json' || property === 'arrayBuffer' || property === 'blob' || property === 'formData') {
        return (...args: unknown[]) => Promise.resolve(
          (getWrappedBodyResponse()[property as 'text'] as (...params: unknown[]) => Promise<unknown>)(...args),
        ).finally(release);
      }
      const value = Reflect.get(target, property, receiver);
      return typeof value === 'function' ? value.bind(target) : value;
    },
  });
  copyObservedResponseMeta(response, wrappedResponse);
  return wrappedResponse;
}

function attachSiteLeaseToResult<T>(result: T, lease: ProxySiteLease): { result: T; held: boolean } {
  if (!lease.isActive()) {
    return { result, held: false };
  }
  if (isResponseLike(result)) {
    return { result: wrapResponseWithSiteLease(result, lease) as T, held: !!result.body && !result.bodyUsed };
  }
  if (result && typeof result === 'object') {
    const record = result as Record<string, unknown>;
    for (const key of ['upstream', 'response']) {
      const candidate = record[key];
      if (!isResponseLike(candidate)) continue;
      const wrapped = wrapResponseWithSiteLease(candidate, lease);
      return { result: { ...record, [key]: wrapped } as T, held: !!candidate.body && !candidate.bodyUsed };
    }
  }
  lease.release();
  return { result, held: false };
}

export function normalizeSiteApiEndpointBaseUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    parsed.search = '';
    parsed.hash = '';
    return stripTrailingSlashes(parsed.toString());
  } catch {
    return stripTrailingSlashes(trimmed);
  }
}

function toIsoTimestamp(now?: string | Date): string {
  if (typeof now === 'string' && now.trim()) return now;
  if (now instanceof Date) return now.toISOString();
  return new Date().toISOString();
}

function compareNullableTimeAsc(left?: string | null, right?: string | null): number {
  if (!left && !right) return 0;
  if (!left) return -1;
  if (!right) return 1;
  return left.localeCompare(right);
}

function isEndpointCoolingDown(endpoint: SiteApiEndpointRow, nowIso: string): boolean {
  return !!endpoint.cooldownUntil && endpoint.cooldownUntil > nowIso;
}

function extractFailureMessage(input: SiteApiEndpointFailureInput): string {
  const direct = typeof input.message === 'string' ? input.message.trim() : '';
  if (direct) return direct;
  const errorMessage = input.error instanceof Error ? input.error.message.trim() : '';
  return errorMessage;
}

function formatFailureReason(status: number | null, message: string): string {
  if (status && message) {
    if (message.match(new RegExp(`^HTTP\\s+${status}\\b`, 'i'))) {
      return message;
    }
    return `HTTP ${status}: ${message}`;
  }
  if (status) return `HTTP ${status}`;
  return message || 'endpoint failure';
}

function classifySiteApiEndpointFailure(
  input: SiteApiEndpointFailureInput,
): SiteApiEndpointFailureDisposition {
  const message = extractFailureMessage(input);
  const status = typeof input.status === 'number'
    ? input.status
    : parseStatusFromFailureMessage(message);
  const failureReason = formatFailureReason(status, message);

  if (status !== null) {
    if (RETRYABLE_STATUS_CODES.has(status)) {
      return { retryable: true, rotateToNextEndpoint: true, failureReason };
    }
    if (NON_RETRYABLE_STATUS_CODES.has(status)) {
      return { retryable: false, rotateToNextEndpoint: false, failureReason };
    }
  }

  if (NETWORK_FAILURE_PATTERNS.some((pattern) => pattern.test(message))) {
    return { retryable: true, rotateToNextEndpoint: true, failureReason };
  }

  return { retryable: false, rotateToNextEndpoint: false, failureReason };
}

export async function selectSiteApiEndpointTarget(
  site: SiteRow,
  now?: string | Date,
  requiredBaseUrl?: string,
  excludedBaseUrls?: ReadonlySet<string>,
): Promise<SiteApiEndpointTarget | null> {
  const nowIso = toIsoTimestamp(now);
  const endpoints: SiteApiEndpointRow[] = await db.select().from(schema.siteApiEndpoints)
    .where(eq(schema.siteApiEndpoints.siteId, site.id))
    .orderBy(asc(schema.siteApiEndpoints.sortOrder), asc(schema.siteApiEndpoints.id))
    .all();

  if (endpoints.length === 0) {
    const baseUrl = normalizeSiteApiEndpointBaseUrl(resolveOpenRouterApiUrl(site.platform, site.url));
    if ((requiredBaseUrl && requiredBaseUrl !== baseUrl) || excludedBaseUrls?.has(baseUrl)) return null;
    return {
      kind: 'site-fallback',
      siteId: site.id,
      endpointId: null,
      baseUrl,
      configuredEndpointCount: 0,
      endpoint: null,
    };
  }

  const valid = endpoints.flatMap((endpoint) => {
    const url = tryResolveOpenRouterApiUrl(site.platform, endpoint.url);
    return url === null ? [] : [{ endpoint, url }];
  });
  if (valid.length === 0) throw new OpenRouterUrlError();
  const eligible = valid
    .filter(({ url }) => !requiredBaseUrl || normalizeSiteApiEndpointBaseUrl(url) === requiredBaseUrl)
    .filter(({ url }) => !excludedBaseUrls?.has(normalizeSiteApiEndpointBaseUrl(url)))
    .filter(({ endpoint }) => (endpoint.enabled ?? true) && !isEndpointCoolingDown(endpoint, nowIso))
    .sort(({ endpoint: left }, { endpoint: right }) => {
      const sortOrder = (left.sortOrder ?? 0) - (right.sortOrder ?? 0);
      if (sortOrder !== 0) return sortOrder;
      const selectionOrder = compareNullableTimeAsc(left.lastSelectedAt, right.lastSelectedAt);
      if (selectionOrder !== 0) return selectionOrder;
      return (left.id ?? 0) - (right.id ?? 0);
    });

  const selected = eligible[0];
  if (!selected) return null;

  return {
    kind: 'endpoint',
    siteId: site.id,
    endpointId: selected.endpoint.id,
    baseUrl: normalizeSiteApiEndpointBaseUrl(selected.url),
    configuredEndpointCount: endpoints.length,
    endpoint: selected.endpoint,
  };
}

async function resolveSiteApiBaseUrl(
  site: SiteRow,
  now?: string | Date,
): Promise<string | null> {
  const target = await selectSiteApiEndpointTarget(site, now);
  return target?.baseUrl || null;
}

export async function requireSiteApiBaseUrl(
  site: SiteRow,
  now?: string | Date,
): Promise<string> {
  const baseUrl = await resolveSiteApiBaseUrl(site, now);
  if (baseUrl) return baseUrl;
  throw new Error('当前站点的 API 请求地址均不可用');
}

export async function recordSiteApiEndpointFailure(
  endpointId: number,
  input: SiteApiEndpointFailureInput,
  now?: string | Date,
): Promise<RecordedSiteApiEndpointFailure> {
  const nowIso = toIsoTimestamp(now);
  const disposition = classifySiteApiEndpointFailure(input);
  const cooldownUntil = disposition.retryable
    ? new Date(Date.parse(nowIso) + SITE_API_ENDPOINT_COOLDOWN_MS).toISOString()
    : null;

  await db.update(schema.siteApiEndpoints).set({
    cooldownUntil,
    lastFailedAt: nowIso,
    lastFailureReason: disposition.failureReason,
    updatedAt: nowIso,
  }).where(eq(schema.siteApiEndpoints.id, endpointId)).run();

  return {
    ...disposition,
    cooldownUntil,
  };
}

export async function recordSiteApiEndpointSuccess(
  endpointId: number,
  now?: string | Date,
): Promise<void> {
  const nowIso = toIsoTimestamp(now);
  await db.update(schema.siteApiEndpoints).set({
    cooldownUntil: null,
    lastSelectedAt: nowIso,
    lastFailureReason: null,
    updatedAt: nowIso,
  }).where(eq(schema.siteApiEndpoints.id, endpointId)).run();
}

export async function runWithSiteApiEndpointPool<T>(
  site: SiteRow,
  operation: (target: SiteApiEndpointTarget) => Promise<T>,
  requiredBaseUrl?: string,
  options?: { readOnly: true; tryNext: (error: unknown) => boolean },
): Promise<T> {
  throwIfRequestTerminated();
  const leaseResult = await proxyChannelCoordinator.acquireSiteLease({
    siteId: site.id,
    maxConcurrency: site.maxConcurrency,
  });
  if (leaseResult.status === 'timeout') {
    throw new SiteApiEndpointRequestError(buildSiteConcurrencyBusyMessage(leaseResult.waitMs), {
      status: 503,
      siteConcurrencyTimeout: true,
    });
  }
  const siteLease = leaseResult.lease;
  let leaseHeldByResult = false;
  const attemptedEndpointIds = new Set<number>();
  // 只读操作不记录推理端点的成败，改由本次请求记住已经尝试的地址。
  const excludedBaseUrls = options?.readOnly ? new Set<string>() : undefined;
  let lastError: unknown;

  try {
    while (true) {
      throwIfRequestTerminated();
      const target = await selectSiteApiEndpointTarget(site, undefined, requiredBaseUrl, excludedBaseUrls);
      if (!target) {
        if (lastError) throw lastError;
        if (requiredBaseUrl) throw new SiteApiEndpointRequestError('原 API 请求地址已不可用', { status: 503 });
        throw new Error('当前站点的 API 请求地址均不可用');
      }
      if (target.endpointId && attemptedEndpointIds.has(target.endpointId)) {
        if (lastError) throw lastError;
        throw new Error('当前站点的 API 请求地址均不可用');
      }

      try {
        throwIfRequestTerminated();
        const result = await operation(target);
        if (target.endpointId && !options?.readOnly) {
          try {
            await recordSiteApiEndpointSuccess(target.endpointId);
          } catch (error) {
            console.warn('[siteApiEndpointService] failed to record endpoint success', error);
          }
        }
        const attached = attachSiteLeaseToResult(result, siteLease);
        leaseHeldByResult = attached.held;
        return attached.result;
      } catch (error) {
        throwIfRequestTerminated();
        lastError = error;
        if (!target.endpointId || (error instanceof SiteApiEndpointRequestError && error.addressIndependent)) {
          throw error;
        }
        const preventReplay = error instanceof SiteApiEndpointRequestError && error.preventReplay;
        if (excludedBaseUrls) {
          if (preventReplay || !options?.tryNext(error)) throw error;
          excludedBaseUrls.add(target.baseUrl);
          continue;
        }

        let recordedFailure: RecordedSiteApiEndpointFailure;
        try {
          recordedFailure = await recordSiteApiEndpointFailure(target.endpointId, {
            status: error instanceof SiteApiEndpointRequestError ? error.status : undefined,
            message: errorMessage(error ?? ''),
            error,
          });
        } catch {
          // 健康记录写入失败不能吞掉上游的错误帧和用量。
          console.warn('[siteApiEndpointService] failed to record endpoint failure');
          throw error;
        }
        if (preventReplay || !recordedFailure.rotateToNextEndpoint) {
          throw error;
        }

        attemptedEndpointIds.add(target.endpointId);
      }
    }
  } finally {
    if (!leaseHeldByResult) siteLease.release();
  }
}
