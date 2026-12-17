import { and, eq } from 'drizzle-orm';
import { scrubLogJson } from './logScrub.js';
import {
  db,
  schema,
  hasProxyLogBillingDetailsColumn,
  hasProxyLogCacheTokensColumns,
  hasProxyLogClientColumns,
  hasProxyLogReasoningEffortColumn,
  hasProxyLogResponseModelColumn,
  hasProxyLogDownstreamApiKeyIdColumn,
  hasProxyLogStreamTimingColumns,
  hasProxyLogRequestTraceIdColumn,
  hasProxyLogTokenIdColumn,
} from '../db/index.js';
import { canonicalizeModelName } from '../shared/modelCanonicalization.js';
import { emitProxyLogCreated } from './proxyLogEventBus.js';
import { getCurrentReasoningEffort } from './reasoningEffort.js';
import { getUpstreamResponseModel } from './upstreamResponseModel.js';
import { isHardConnectivityFailure } from './routeConnectivityLookup.js';
import { emptyConnectivityHealth, recordConnectivityAttempt, shouldMarkDisconnected } from './routeConnectivityPolicy.js';

export type ProxyLogInsertInput = {
  routeId?: number | null;
  channelId?: number | null;
  accountId?: number | null;
  downstreamApiKeyId?: number | null;
  modelRequested?: string | null;
  modelActual?: string | null;
  responseModel?: string | null;
  status?: string | null;
  httpStatus?: number | null;
  isStream?: boolean | null;
  firstByteLatencyMs?: number | null;
  latencyMs?: number | null;
  promptTokens?: number | null;
  completionTokens?: number | null;
  totalTokens?: number | null;
  cacheReadTokens?: number | null;
  cacheCreationTokens?: number | null;
  reasoningEffort?: string | null;
  estimatedCost?: number | null;
  billingDetails?: unknown;
  clientFamily?: string | null;
  clientAppId?: string | null;
  clientAppName?: string | null;
  clientConfidence?: string | null;
  errorMessage?: string | null;
  requestTraceId?: string | null;
  tokenId?: number | null;
  retryCount?: number | null;
  createdAt?: string | null;
};

function buildProxyLogCoreSelectFields() {
  return {
    id: schema.proxyLogs.id,
    routeId: schema.proxyLogs.routeId,
    channelId: schema.proxyLogs.channelId,
    accountId: schema.proxyLogs.accountId,
    downstreamApiKeyId: schema.proxyLogs.downstreamApiKeyId,
    modelRequested: schema.proxyLogs.modelRequested,
    modelActual: schema.proxyLogs.modelActual,
    status: schema.proxyLogs.status,
    httpStatus: schema.proxyLogs.httpStatus,
    latencyMs: schema.proxyLogs.latencyMs,
    promptTokens: schema.proxyLogs.promptTokens,
    completionTokens: schema.proxyLogs.completionTokens,
    totalTokens: schema.proxyLogs.totalTokens,
    estimatedCost: schema.proxyLogs.estimatedCost,
    errorMessage: schema.proxyLogs.errorMessage,
    retryCount: schema.proxyLogs.retryCount,
    createdAt: schema.proxyLogs.createdAt,
  };
}

function buildProxyLogClientSelectFields() {
  return {
    clientFamily: schema.proxyLogs.clientFamily,
    clientAppId: schema.proxyLogs.clientAppId,
    clientAppName: schema.proxyLogs.clientAppName,
    clientConfidence: schema.proxyLogs.clientConfidence,
  };
}

function buildProxyLogStreamTimingSelectFields() {
  return {
    isStream: schema.proxyLogs.isStream,
    firstByteLatencyMs: schema.proxyLogs.firstByteLatencyMs,
  };
}

function buildProxyLogRequestTraceSelectFields() {
  return {
    requestTraceId: schema.proxyLogs.requestTraceId,
  };
}

function buildProxyLogTokenSelectFields() {
  return {
    tokenId: schema.proxyLogs.tokenId,
  };
}

function buildProxyLogSelectFields(options?: {
  includeBillingDetails?: boolean;
  includeCacheTokens?: boolean;
  includeClientFields?: boolean;
  includeStreamTimingFields?: boolean;
  includeRequestTraceId?: boolean;
  includeTokenId?: boolean;
}) {
  return {
    ...buildProxyLogCoreSelectFields(),
    ...(options?.includeCacheTokens ? {
      cacheReadTokens: schema.proxyLogs.cacheReadTokens,
      cacheCreationTokens: schema.proxyLogs.cacheCreationTokens,
      reasoningEffort: schema.proxyLogs.reasoningEffort,
      responseModel: schema.proxyLogs.responseModel,
    } : {}),
    ...(options?.includeStreamTimingFields ? buildProxyLogStreamTimingSelectFields() : {}),
    ...(options?.includeClientFields ? buildProxyLogClientSelectFields() : {}),
    ...(options?.includeBillingDetails ? { billingDetails: schema.proxyLogs.billingDetails } : {}),
    ...(options?.includeRequestTraceId ? buildProxyLogRequestTraceSelectFields() : {}),
    ...(options?.includeTokenId ? buildProxyLogTokenSelectFields() : {}),
  };
}

export function getProxyLogBaseSelectFields() {
  return buildProxyLogCoreSelectFields();
}

export type ProxyLogSelectFields = ReturnType<typeof buildProxyLogSelectFields>;

export type ResolvedProxyLogSelectFields = {
  includeBillingDetails: boolean;
  includeCacheTokens: boolean;
  includeClientFields: boolean;
  includeStreamTimingFields: boolean;
  includeRequestTraceId: boolean;
  includeTokenId: boolean;
  fields: ProxyLogSelectFields;
};

export async function resolveProxyLogSelectFields(options?: {
  includeBillingDetails?: boolean;
  includeCacheTokens?: boolean;
  includeClientFields?: boolean;
  includeStreamTimingFields?: boolean;
  includeRequestTraceId?: boolean;
  includeTokenId?: boolean;
}) {
  const includeBillingDetails = options?.includeBillingDetails === true
    && await hasProxyLogBillingDetailsColumn();
  const includeCacheTokens = options?.includeCacheTokens !== false
    && await hasProxyLogCacheTokensColumns();
  const includeClientFields = options?.includeClientFields !== false
    && await hasProxyLogClientColumns();
  const includeStreamTimingFields = options?.includeStreamTimingFields !== false
    && await hasProxyLogStreamTimingColumns();
  const includeRequestTraceId = options?.includeRequestTraceId !== false
    && await hasProxyLogRequestTraceIdColumn();
  const includeTokenId = options?.includeTokenId !== false
    && await hasProxyLogTokenIdColumn();

  return {
    includeBillingDetails,
    includeCacheTokens,
    includeClientFields,
    includeStreamTimingFields,
    includeRequestTraceId,
    includeTokenId,
    fields: buildProxyLogSelectFields({
      includeBillingDetails,
      includeCacheTokens,
      includeClientFields,
      includeStreamTimingFields,
      includeRequestTraceId,
      includeTokenId,
    }),
  };
}

export async function withProxyLogSelectFields<T>(
  runner: (selection: ResolvedProxyLogSelectFields) => Promise<T>,
  options?: {
    includeBillingDetails?: boolean;
    includeCacheTokens?: boolean;
    includeClientFields?: boolean;
    includeStreamTimingFields?: boolean;
    includeRequestTraceId?: boolean;
  },
): Promise<T> {
  let selection = await resolveProxyLogSelectFields(options);

  while (true) {
    try {
      return await runner(selection);
    } catch (error) {
      if (selection.includeBillingDetails && isMissingBillingDetailsColumnError(error)) {
        selection = {
          includeBillingDetails: false,
          includeCacheTokens: selection.includeCacheTokens,
          includeClientFields: selection.includeClientFields,
          includeStreamTimingFields: selection.includeStreamTimingFields,
          includeRequestTraceId: selection.includeRequestTraceId,
          includeTokenId: selection.includeTokenId,
          fields: buildProxyLogSelectFields({
            includeBillingDetails: false,
            includeCacheTokens: selection.includeCacheTokens,
            includeClientFields: selection.includeClientFields,
            includeStreamTimingFields: selection.includeStreamTimingFields,
            includeRequestTraceId: selection.includeRequestTraceId,
            includeTokenId: selection.includeTokenId,
          }),
        };
        continue;
      }

      if (selection.includeCacheTokens && isMissingProxyLogCacheTokensColumnsError(error)) {
        selection = {
          includeBillingDetails: selection.includeBillingDetails,
          includeCacheTokens: false,
          includeClientFields: selection.includeClientFields,
          includeStreamTimingFields: selection.includeStreamTimingFields,
          includeRequestTraceId: selection.includeRequestTraceId,
          includeTokenId: selection.includeTokenId,
          fields: buildProxyLogSelectFields({
            includeBillingDetails: selection.includeBillingDetails,
            includeCacheTokens: false,
            includeClientFields: selection.includeClientFields,
            includeStreamTimingFields: selection.includeStreamTimingFields,
            includeRequestTraceId: selection.includeRequestTraceId,
            includeTokenId: selection.includeTokenId,
          }),
        };
        continue;
      }

      if (selection.includeClientFields && isMissingProxyLogClientColumnsError(error)) {
        selection = {
          includeBillingDetails: selection.includeBillingDetails,
          includeCacheTokens: selection.includeCacheTokens,
          includeClientFields: false,
          includeStreamTimingFields: selection.includeStreamTimingFields,
          includeRequestTraceId: selection.includeRequestTraceId,
          includeTokenId: selection.includeTokenId,
          fields: buildProxyLogSelectFields({
            includeBillingDetails: selection.includeBillingDetails,
            includeCacheTokens: selection.includeCacheTokens,
            includeClientFields: false,
            includeStreamTimingFields: selection.includeStreamTimingFields,
            includeRequestTraceId: selection.includeRequestTraceId,
            includeTokenId: selection.includeTokenId,
          }),
        };
        continue;
      }

      if (selection.includeStreamTimingFields && isMissingProxyLogStreamTimingColumnsError(error)) {
        selection = {
          includeBillingDetails: selection.includeBillingDetails,
          includeCacheTokens: selection.includeCacheTokens,
          includeClientFields: selection.includeClientFields,
          includeStreamTimingFields: false,
          includeRequestTraceId: selection.includeRequestTraceId,
          includeTokenId: selection.includeTokenId,
          fields: buildProxyLogSelectFields({
            includeBillingDetails: selection.includeBillingDetails,
            includeCacheTokens: selection.includeCacheTokens,
            includeClientFields: selection.includeClientFields,
            includeStreamTimingFields: false,
            includeRequestTraceId: selection.includeRequestTraceId,
            includeTokenId: selection.includeTokenId,
          }),
        };
        continue;
      }

      if (selection.includeRequestTraceId && isMissingProxyLogRequestTraceIdColumnError(error)) {
        selection = {
          includeBillingDetails: selection.includeBillingDetails,
          includeCacheTokens: selection.includeCacheTokens,
          includeClientFields: selection.includeClientFields,
          includeStreamTimingFields: selection.includeStreamTimingFields,
          includeRequestTraceId: false,
          includeTokenId: selection.includeTokenId,
          fields: buildProxyLogSelectFields({
            includeBillingDetails: selection.includeBillingDetails,
            includeCacheTokens: selection.includeCacheTokens,
            includeClientFields: selection.includeClientFields,
            includeStreamTimingFields: selection.includeStreamTimingFields,
            includeRequestTraceId: false,
            includeTokenId: selection.includeTokenId,
          }),
        };
        continue;
      }

      if (selection.includeTokenId && isMissingProxyLogTokenIdColumnError(error)) {
        selection = {
          includeBillingDetails: selection.includeBillingDetails,
          includeCacheTokens: selection.includeCacheTokens,
          includeClientFields: selection.includeClientFields,
          includeStreamTimingFields: selection.includeStreamTimingFields,
          includeRequestTraceId: selection.includeRequestTraceId,
          includeTokenId: false,
          fields: buildProxyLogSelectFields({
            includeBillingDetails: selection.includeBillingDetails,
            includeCacheTokens: selection.includeCacheTokens,
            includeClientFields: selection.includeClientFields,
            includeStreamTimingFields: selection.includeStreamTimingFields,
            includeRequestTraceId: selection.includeRequestTraceId,
            includeTokenId: false,
          }),
        };
        continue;
      }

      throw error;
    }
  }
}

export function parseProxyLogBillingDetails(value: unknown): Record<string, unknown> | null {
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  if (typeof value !== 'string' || value.trim().length === 0) return null;
  try {
    const parsed = JSON.parse(value);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? parsed as Record<string, unknown>
      : null;
  } catch {
    return null;
  }
}

function toNonNegativeIntOrNull(value: unknown): number | null {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isFinite(n) || n < 0) return null;
  return Math.trunc(n);
}

function normalizeProxyLogStoreErrorMessage(error: unknown): string {
  const message = typeof error === 'object' && error && 'message' in error
    ? String((error as { message?: unknown }).message || '')
    : String(error || '');
  return message.toLowerCase();
}

export function isMissingBillingDetailsColumnError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('billing_details')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogCacheTokensColumnsError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('cache_read_tokens')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogReasoningEffortColumnError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('reasoning_effort')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogResponseModelColumnError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('response_model')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingDownstreamApiKeyIdColumnError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('downstream_api_key_id')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogClientColumnsError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  const hasClientColumnReference = [
    'client_family',
    'client_app_id',
    'client_app_name',
    'client_confidence',
  ].some((columnName) => lowered.includes(columnName));

  return hasClientColumnReference
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogStreamTimingColumnsError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  const hasStreamTimingColumnReference = [
    'is_stream',
    'first_byte_latency_ms',
  ].some((columnName) => lowered.includes(columnName));

  return hasStreamTimingColumnReference
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogRequestTraceIdColumnError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('request_trace_id')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}

export function isMissingProxyLogTokenIdColumnError(error: unknown): boolean {
  const lowered = normalizeProxyLogStoreErrorMessage(error);
  return lowered.includes('token_id')
    && (
      lowered.includes('does not exist')
      || lowered.includes('unknown column')
      || lowered.includes('no such column')
      || lowered.includes('has no column named')
    );
}


/**
 * Serialize the read-modify-write per (account, model). Concurrent proxy
 * requests for the same model used to race — each read the same window and
 * overwrote the other's update, so failure evidence was systematically lost
 * and a hard-broken channel could keep its connectivity bonus forever.
 */
const connectivityUpdateChains = new Map<string, Promise<void>>();

function updateModelConnectivityFromProxyLog(input: ProxyLogInsertInput): void {
  const accountId = Number(input.accountId);
  if (!Number.isFinite(accountId) || accountId <= 0) return;

  const status = String(input.status || '').toLowerCase();
  if (status !== 'success' && status !== 'failed') return;
  if (status === 'failed' && !isHardConnectivityFailure(status, input.httpStatus, input.errorMessage)) return;

  const modelName = String(input.modelActual || input.modelRequested || '').trim();
  if (!modelName) return;

  const key = `${accountId}\u0000${modelName}`;
  const previous = connectivityUpdateChains.get(key) ?? Promise.resolve();
  const next = previous
    .catch(() => undefined)
    .then(() => applyModelConnectivityUpdate(input))
    .catch(() => undefined)
    .finally(() => {
      if (connectivityUpdateChains.get(key) === next) connectivityUpdateChains.delete(key);
    });
  connectivityUpdateChains.set(key, next);
}

async function applyModelConnectivityUpdate(input: ProxyLogInsertInput): Promise<void> {
  const accountId = Number(input.accountId);
  if (!Number.isFinite(accountId) || accountId <= 0) return;

  const status = String(input.status || '').toLowerCase();
  if (status !== 'success' && status !== 'failed') return;

  // Only transport-level failures say anything about reachability; 4xx/429 are
  // request-shape or policy rejections already handled by the channel cooldown.
  if (status === 'failed' && !isHardConnectivityFailure(status, input.httpStatus, input.errorMessage)) return;

  const modelName = String(input.modelActual || input.modelRequested || '').trim();
  if (!modelName) return;

  const available = status === 'success';
  const latencyMs = typeof input.latencyMs === 'number' && Number.isFinite(input.latencyMs)
    ? Math.max(0, Math.round(input.latencyMs))
    : null;
  const checkedAt = input.createdAt || new Date().toISOString();

  try {
    const existing = await db.select({
      id: schema.modelAvailability.id,
      connectivity: schema.modelAvailability.connectivity,
      consecutiveHardFailures: schema.modelAvailability.consecutiveHardFailures,
      consecutiveSuccesses: schema.modelAvailability.consecutiveSuccesses,
      hardFailureBits: schema.modelAvailability.hardFailureBits,
      hardFailureSamples: schema.modelAvailability.hardFailureSamples,
    })
      .from(schema.modelAvailability)
      .where(and(
        eq(schema.modelAvailability.accountId, accountId),
        eq(schema.modelAvailability.modelName, modelName),
      ))
      .get();

    if (existing?.id) {
      const nextHealth = recordConnectivityAttempt({
        consecutiveHardFailures: existing.consecutiveHardFailures ?? 0,
        consecutiveSuccesses: existing.consecutiveSuccesses ?? 0,
        hardFailureBits: existing.hardFailureBits ?? 0,
        hardFailureSamples: existing.hardFailureSamples ?? 0,
      }, available ? 'success' : 'hard_failure');
      // A success is positive proof. A hard failure only flips the flag once the
      // streak/window policy says the channel is actually unreachable; a single
      // hiccup must not take a healthy channel out for the whole TTL.
      const nextConnectivity = available
        ? true
        : (shouldMarkDisconnected(nextHealth)
          ? false
          : (existing.connectivity === false ? false : (existing.connectivity ?? null)));
      await db.update(schema.modelAvailability)
        .set({
          connectivity: nextConnectivity,
          ...nextHealth,
          ...(latencyMs != null ? { latencyMs } : {}),
          checkedAt,
        })
        .where(eq(schema.modelAvailability.id, existing.id))
        .run();
      return;
    }

    // Create listing + connectivity only when traffic proves the model works.
    if (available) {
      await db.insert(schema.modelAvailability).values({
        accountId,
        modelName,
        available: true,
        connectivity: true,
        latencyMs,
        checkedAt,
        ...recordConnectivityAttempt(emptyConnectivityHealth(), 'success'),
      }).run();
    }
  } catch {
    // best-effort; never break proxy logging
  }
}

export async function insertProxyLog(input: ProxyLogInsertInput): Promise<void> {
  // Normalize the downstream-requested model name so provider prefixes
  // (e.g. "mimo/mimo-v2.5") and free/date aliases are collapsed to the
  // canonical key before persisting. model_actual keeps its raw upstream
  // name because that is what the channel forwards to the provider.
  const modelRequested = input.modelRequested
    ? (canonicalizeModelName(input.modelRequested) || input.modelRequested)
    : null;
  const baseValues = {
    routeId: input.routeId ?? null,
    channelId: input.channelId ?? null,
    accountId: input.accountId ?? null,
    modelRequested,
    modelActual: input.modelActual ?? null,
    status: input.status ?? null,
    httpStatus: input.httpStatus ?? null,
    latencyMs: input.latencyMs ?? null,
    promptTokens: input.promptTokens ?? null,
    completionTokens: input.completionTokens ?? null,
    totalTokens: input.totalTokens ?? null,
    estimatedCost: input.estimatedCost ?? null,
    errorMessage: input.errorMessage == null ? null : scrubLogJson(String(input.errorMessage)),
    retryCount: input.retryCount ?? 0,
    createdAt: input.createdAt ?? null,
  };
  const serializedBillingDetails = input.billingDetails == null
    ? null
    : JSON.stringify(input.billingDetails);
  const includeBillingDetails = serializedBillingDetails !== null
    && await hasProxyLogBillingDetailsColumn();
  // Cache split: prefer an explicit value, otherwise lift it from the billing
  // details the proxy surfaces already record (usage.cacheReadTokens /
  // cacheCreationTokens), so the usage log list can show real input without
  // threading the value through every record call site.
  const billingUsage = (input.billingDetails as {
    usage?: { cacheReadTokens?: unknown; cacheCreationTokens?: unknown };
  } | null | undefined)?.usage;
  const cacheReadTokens = input.cacheReadTokens ?? toNonNegativeIntOrNull(billingUsage?.cacheReadTokens);
  const cacheCreationTokens = input.cacheCreationTokens ?? toNonNegativeIntOrNull(billingUsage?.cacheCreationTokens);
  // Reasoning effort: an explicit value wins, otherwise use whatever the proxy
  // router captured for this request (chat: reasoning_effort, responses:
  // reasoning.effort).
  const reasoningEffort = input.reasoningEffort ?? getCurrentReasoningEffort();
  // Response model: the `model` the upstream itself reported for this request
  // (captured in upstreamResponseModel.ts while the payload was parsed).
  const responseModel = input.responseModel ?? getUpstreamResponseModel();
  const requestedCacheTokens = cacheReadTokens != null || cacheCreationTokens != null;
  const includeCacheTokens = requestedCacheTokens
    && await hasProxyLogCacheTokensColumns();
  const includeDownstreamApiKeyId = input.downstreamApiKeyId != null
    && await hasProxyLogDownstreamApiKeyIdColumn();
  const requestedClientFields = [
    input.clientFamily,
    input.clientAppId,
    input.clientAppName,
    input.clientConfidence,
  ].some((value) => value != null && String(value).trim().length > 0);
  const includeClientFields = requestedClientFields
    && await hasProxyLogClientColumns();
  const requestedStreamTimingFields = input.isStream != null || input.firstByteLatencyMs != null;
  const includeStreamTimingFields = requestedStreamTimingFields
    && await hasProxyLogStreamTimingColumns();
  const includeRequestTraceId = Boolean(input.requestTraceId && String(input.requestTraceId).trim())
    && await hasProxyLogRequestTraceIdColumn();
  const includeTokenId = input.tokenId != null && input.tokenId > 0
    && await hasProxyLogTokenIdColumn();

  let allowBillingDetails = includeBillingDetails;
  let allowCacheTokens = includeCacheTokens;
  let allowReasoningEffort = reasoningEffort != null && await hasProxyLogReasoningEffortColumn();
  let allowResponseModel = responseModel != null && await hasProxyLogResponseModelColumn();
  let allowDownstreamApiKeyId = includeDownstreamApiKeyId;
  let allowClientFields = includeClientFields;
  let allowStreamTimingFields = includeStreamTimingFields;
  let allowRequestTraceId = includeRequestTraceId;
  let allowTokenId = includeTokenId;

  while (true) {
    const values = {
      ...baseValues,
      ...(allowRequestTraceId
        ? { requestTraceId: input.requestTraceId ?? null }
        : {}),
      ...(allowTokenId ? { tokenId: input.tokenId } : {}),
      ...(allowStreamTimingFields
        ? {
          isStream: input.isStream ?? null,
          firstByteLatencyMs: input.firstByteLatencyMs ?? null,
        }
        : {}),
      ...(allowBillingDetails ? { billingDetails: serializedBillingDetails } : {}),
      ...(allowCacheTokens
        ? {
          cacheReadTokens,
          cacheCreationTokens,
        }
        : {}),
      ...(allowReasoningEffort ? { reasoningEffort } : {}),
      ...(allowResponseModel ? { responseModel } : {}),
      ...(allowDownstreamApiKeyId ? { downstreamApiKeyId: input.downstreamApiKeyId } : {}),
      ...(allowClientFields
        ? {
          clientFamily: input.clientFamily ?? null,
          clientAppId: input.clientAppId ?? null,
          clientAppName: input.clientAppName ?? null,
          clientConfidence: input.clientConfidence ?? null,
        }
        : {}),
    };

    try {
      await db.insert(schema.proxyLogs).values(values).run();
      void updateModelConnectivityFromProxyLog(input);
      emitProxyLogCreated({
        id: 0,
        siteId: null,
        modelRequested: input.modelRequested ?? null,
        status: input.status ?? null,
        createdAt: input.createdAt ?? null,
      });
      return;
    } catch (error) {
      if (allowBillingDetails && isMissingBillingDetailsColumnError(error)) {
        allowBillingDetails = false;
        continue;
      }

      if (allowReasoningEffort && isMissingProxyLogReasoningEffortColumnError(error)) {
        allowReasoningEffort = false;
        continue;
      }

      if (allowResponseModel && isMissingProxyLogResponseModelColumnError(error)) {
        allowResponseModel = false;
        continue;
      }

      if (allowCacheTokens && isMissingProxyLogCacheTokensColumnsError(error)) {
        allowCacheTokens = false;
        continue;
      }

      if (allowDownstreamApiKeyId && isMissingDownstreamApiKeyIdColumnError(error)) {
        allowDownstreamApiKeyId = false;
        continue;
      }

      if (allowClientFields && isMissingProxyLogClientColumnsError(error)) {
        allowClientFields = false;
        continue;
      }

      if (allowStreamTimingFields && isMissingProxyLogStreamTimingColumnsError(error)) {
        allowStreamTimingFields = false;
        continue;
      }

      if (allowRequestTraceId && isMissingProxyLogRequestTraceIdColumnError(error)) {
        allowRequestTraceId = false;
        continue;
      }

      if (allowTokenId && isMissingProxyLogTokenIdColumnError(error)) {
        allowTokenId = false;
        continue;
      }

      throw error;
    }
  }
}
