import { isClaudeFamilyModel } from '../../shared/modelBrand.js';
import { classifyProxyEndpoint } from '../../shared/proxyLogMeta.js';
import { createHash } from 'node:crypto';
import type { UpstreamEndpoint } from '../proxy-core/orchestration/upstreamRequest.js';
import type { ConversationFileInputSummary } from '../proxy-core/capabilities/conversationFileCapabilities.js';
import { isModelUnsupportedErrorMessage, isProtocolEndpointFailureMessage } from '../proxy-core/orchestration/failureVocabulary.js';
import type { DownstreamFormat } from '../transformers/shared/normalized.js';
import {
  inferSuggestedEndpointFromUpstreamError,
  inferRequiredEndpointFromProtocolError,
  isEndpointDispatchDeniedError,
  isEndpointDowngradeError,
  isUnsupportedMediaTypeError,
  parseEndpointErrorShape,
} from '../transformers/shared/endpointCompatibility.js';

export type EndpointPreference = DownstreamFormat | 'responses';
export type UpstreamEndpointRuntimeMemoryWrite =
  | {
    action: 'success';
    endpoint: UpstreamEndpoint;
    preferredEndpoint: UpstreamEndpoint;
    stateKey: string;
    timestampMs: number;
  }
  | {
    action: 'failure';
    endpoint: UpstreamEndpoint;
    blockedEndpoint: UpstreamEndpoint;
    preferredEndpoint: UpstreamEndpoint | null;
    stateKey: string;
    timestampMs: number;
  };

export type EndpointCapabilityProfile = {
  modelKey: string;
  preferMessagesForClaudeModel: boolean;
  hasImageInput: boolean;
  hasAudioInput: boolean;
  hasNonImageFileInput: boolean;
  hasRemoteDocumentUrl: boolean;
  wantsNativeResponsesReasoning: boolean;
  wantsContinuationAwareResponses: boolean;
};

type AccountEvidence = { support: 'supported' | 'unsupported'; expiresAt: number };

export type EndpointRequestCapabilities = {
  hasNonImageFileInput?: boolean;
  conversationFileSummary?: ConversationFileInputSummary;
  wantsNativeResponsesReasoning?: boolean;
  wantsContinuationAwareResponses?: boolean;
};

type CapabilityInput = {
  modelName?: string;
  requestedModelHint?: string;
  requestCapabilities?: EndpointRequestCapabilities;
};

type PreferenceScope = {
  siteId: number;
  downstreamFormat: EndpointPreference;
};

export type EndpointRuntimeContext = PreferenceScope & CapabilityInput & {
  accountId?: number;
  identityRevision?: number;
};

type EndpointObservation = EndpointRuntimeContext & {
  endpoint: UpstreamEndpoint;
  requestPath?: string;
};

type EndpointRuntimeState = {
  preferredEndpoint: UpstreamEndpoint | null;
  preferredUpdatedAtMs: number;
  lastTouchedAtMs: number;
  blockedUntilMsByEndpoint: Partial<Record<UpstreamEndpoint, number>>;
};

const ENDPOINT_RUNTIME_PREFERRED_TTL_MS = 24 * 60 * 60 * 1000;
const ENDPOINT_RUNTIME_BLOCK_TTL_MS = 6 * 60 * 60 * 1000;
const MAX_ENDPOINT_RUNTIME_STATES = 512;
export const MAX_ENDPOINT_RUNTIME_MODEL_KEY_LENGTH = 64;
export const MODEL_KEY_HASH_SUFFIX_LENGTH = 8;

const endpointRuntimeStates = new Map<string, EndpointRuntimeState>();
let nextEndpointSweepMs = Infinity;
// 展示证据跨客户端协议复用，独立限量，不能创建或挤出调度偏好。
const accountEndpointEvidence = new Map<string, AccountEvidence>();

export function boundEndpointRuntimeModelKey(value: string): string {
  if (value.length <= MAX_ENDPOINT_RUNTIME_MODEL_KEY_LENGTH) {
    return value;
  }

  const prefix = value.slice(0, MAX_ENDPOINT_RUNTIME_MODEL_KEY_LENGTH);
  const hash = createHash('sha256')
    .update(value)
    .digest('hex')
    .slice(0, MODEL_KEY_HASH_SUFFIX_LENGTH);
  return `${prefix}-${hash}`;
}

function normalizeEndpointRuntimeModelKey(...values: Array<string | undefined>): string {
  for (const value of values) {
    const normalized = value?.trim().toLowerCase();
    if (normalized) return boundEndpointRuntimeModelKey(normalized);
  }
  return boundEndpointRuntimeModelKey('unknown-model');
}

export function buildEndpointCapabilityProfile(input?: CapabilityInput): EndpointCapabilityProfile {
  const conversationFileSummary = input?.requestCapabilities?.conversationFileSummary;
  return {
    modelKey: normalizeEndpointRuntimeModelKey(input?.modelName, input?.requestedModelHint),
    preferMessagesForClaudeModel: (
      isClaudeFamilyModel(input?.modelName ?? '')
      || isClaudeFamilyModel(input?.requestedModelHint ?? '')
    ),
    hasImageInput: conversationFileSummary?.hasImage === true,
    hasAudioInput: conversationFileSummary?.hasAudio === true,
    hasNonImageFileInput: (
      conversationFileSummary?.hasDocument === true
      || input?.requestCapabilities?.hasNonImageFileInput === true
    ),
    hasRemoteDocumentUrl: (
      conversationFileSummary?.hasRemoteDocumentUrl === true
    ),
    wantsNativeResponsesReasoning: input?.requestCapabilities?.wantsNativeResponsesReasoning === true,
    wantsContinuationAwareResponses: input?.requestCapabilities?.wantsContinuationAwareResponses === true,
  };
}

function shouldUseEndpointRuntimeMemory(capabilityProfile: EndpointCapabilityProfile): boolean {
  return (
    !capabilityProfile.hasImageInput
    && !capabilityProfile.hasAudioInput
    && !capabilityProfile.hasNonImageFileInput
  );
}

function buildEndpointRuntimeStateKey(input: PreferenceScope, capabilityProfile: EndpointCapabilityProfile): string {
  return [
    String(input.siteId),
    input.downstreamFormat,
    capabilityProfile.modelKey,
    capabilityProfile.hasNonImageFileInput ? 'files' : 'nofiles',
    capabilityProfile.hasRemoteDocumentUrl ? 'remoteurl' : 'noremoteurl',
    capabilityProfile.wantsNativeResponsesReasoning ? 'reasoning' : 'noreasoning',
    capabilityProfile.wantsContinuationAwareResponses ? 'continuation' : 'nocontinuation',
  ].join(':');
}

function lastEndpointBlockUntilMs(state: EndpointRuntimeState): number {
  let untilMs = -Infinity;
  for (const blockedUntil of Object.values(state.blockedUntilMsByEndpoint)) {
    if (blockedUntil > untilMs) untilMs = blockedUntil;
  }
  return untilMs;
}

function touchEndpointRuntimeState(state: EndpointRuntimeState, nowMs: number): void {
  state.lastTouchedAtMs = nowMs;
  // 批量清理要等访问期限结束。刷新或淘汰旧项后，这个下界可能偏早。
  nextEndpointSweepMs = Math.min(nextEndpointSweepMs, nowMs + ENDPOINT_RUNTIME_PREFERRED_TTL_MS);
}

function sweepEndpointRuntimeStates(nowMs: number): void {
  if (nowMs < nextEndpointSweepMs) return;
  nextEndpointSweepMs = Infinity;
  for (const [key, state] of endpointRuntimeStates) {
    let expiresAt = lastEndpointBlockUntilMs(state);
    const preferredUntil = state.preferredUpdatedAtMs + ENDPOINT_RUNTIME_PREFERRED_TTL_MS;
    const touchedUntil = state.lastTouchedAtMs + ENDPOINT_RUNTIME_PREFERRED_TTL_MS;
    if (state.preferredEndpoint && preferredUntil > expiresAt) expiresAt = preferredUntil;
    if (touchedUntil > expiresAt) expiresAt = touchedUntil;
    if (expiresAt > nowMs) nextEndpointSweepMs = Math.min(nextEndpointSweepMs, expiresAt);
    else endpointRuntimeStates.delete(key);
  }
}

function enforceEndpointRuntimeStateLimit(): void {
  if (endpointRuntimeStates.size <= MAX_ENDPOINT_RUNTIME_STATES) return;
  // 每次只增加一项，访问时间相同时保持原有的插入顺序。
  let oldest: [string, EndpointRuntimeState] | undefined;
  for (const entry of endpointRuntimeStates) {
    if (!oldest || entry[1].lastTouchedAtMs < oldest[1].lastTouchedAtMs) oldest = entry;
  }
  if (oldest) endpointRuntimeStates.delete(oldest[0]);
}

function getOrCreateEndpointRuntimeState(key: string, nowMs: number): EndpointRuntimeState {
  sweepEndpointRuntimeStates(nowMs);
  let state = endpointRuntimeStates.get(key);
  if (!state) {
    state = {
      preferredEndpoint: null,
      preferredUpdatedAtMs: nowMs,
      lastTouchedAtMs: nowMs,
      blockedUntilMsByEndpoint: {},
    };
    endpointRuntimeStates.set(key, state);
    enforceEndpointRuntimeStateLimit();
  }
  touchEndpointRuntimeState(state, nowMs);
  return state;
}

function inferSuggestedEndpointFromError(
  endpoint: UpstreamEndpoint,
  errorText?: string | null,
): UpstreamEndpoint | null {
  const suggestedEndpoint = inferSuggestedEndpointFromUpstreamError(errorText);
  return suggestedEndpoint && endpoint !== suggestedEndpoint ? suggestedEndpoint : null;
}

function shouldBlockEndpointByError(
  endpoint: UpstreamEndpoint,
  status: number,
  errorText?: string | null,
): boolean {
  if (isEndpointDispatchDeniedError(status, errorText)) return true;
  if (status === 404 || status === 405 || status === 415 || status === 501) return true;
  if (isUnsupportedMediaTypeError(status, errorText)) return true;

  const rawText = errorText || '';
  const requiredEndpoint = inferRequiredEndpointFromProtocolError(rawText);
  if (requiredEndpoint) {
    return endpoint !== requiredEndpoint;
  }

  return isEndpointDowngradeError(status, errorText);
}

// 选路可因请求格式而暂避某个端点，展示“不支持”则需要端点本身被拒绝的依据。
function isEndpointRejection(endpoint: UpstreamEndpoint, status: number, errorText?: string | null) {
  if (![400, 403, 404, 405, 415, 422, 501].includes(status)) return false;
  if (isModelUnsupportedErrorMessage(errorText)) return false;
  if (status === 405 || status === 501) return true;
  if (status === 403) return isEndpointDispatchDeniedError(status, errorText);

  const { code, type, message, text } = parseEndpointErrorShape(errorText);
  const reason = message || text.trim();
  const target = reason.match(
    /(?:^use|\bplease use|\bmust use|\bswitch to|\bonly supports?)\s+(?:the\s+)?(\/[\w/-]+|\w+(?: completions)? (?:endpoint|api)\b)/,
  );
  if (target) {
    const required = target[1].startsWith('/')
      ? classifyProxyEndpoint(target[1])?.protocol
      : inferSuggestedEndpointFromUpstreamError(target[1]);
    return !!required && required !== endpoint;
  }
  const codes = ['endpoint_not_found', 'unknown_endpoint', 'unsupported_endpoint', 'unsupported_path'];
  if (codes.includes(code) || codes.includes(type)) return true;
  if (isProtocolEndpointFailureMessage(reason)) return true;
  const rejected = reason.match(
    /(\bendpoint|\/[\w/-]{1,64})\s+(?:(?:is|was)\s+)?(?:not supported|unsupported|not implemented|not found|does not exist)\b/,
  );
  if (rejected) return rejected[1] === 'endpoint' || classifyProxyEndpoint(rejected[1])?.protocol === endpoint;
  return status === 404 && /404 page not found|cannot post \/|invalid url \(post \/|(?:path|route) not found/.test(reason);
}

function shouldRememberSuccessfulEndpoint(input: EndpointObservation): boolean {
  if (input.downstreamFormat !== 'responses') return true;
  return input.endpoint === 'responses';
}

function accountEvidenceKey(
  input: Pick<EndpointObservation, 'siteId' | 'accountId' | 'identityRevision' | 'endpoint'>,
  modelKey: string,
) {
  return [input.siteId, input.accountId, input.identityRevision, input.endpoint, modelKey].join(':');
}

function recordAccountEvidence(
  input: EndpointObservation,
  modelKey: string,
  support: AccountEvidence['support'],
  expiresAt: number,
) {
  if (!input.accountId || input.identityRevision == null) return;
  // 候选名称可能经过提供方适配。只有实际派发到该协议，才能作为同协议能力的依据。
  if (input.requestPath && classifyProxyEndpoint(input.requestPath)?.protocol !== input.endpoint) return;
  const key = accountEvidenceKey(input, modelKey);
  accountEndpointEvidence.delete(key);
  accountEndpointEvidence.set(key, { support, expiresAt });
  if (accountEndpointEvidence.size > MAX_ENDPOINT_RUNTIME_STATES) {
    accountEndpointEvidence.delete(accountEndpointEvidence.keys().next().value!);
  }
}

export function getAccountEndpointEvidence(input: {
  siteId: number;
  accountId: number;
  identityRevision: number;
  modelName: string;
  endpoint: UpstreamEndpoint;
}) {
  const key = accountEvidenceKey(input, normalizeEndpointRuntimeModelKey(input.modelName));
  const evidence = accountEndpointEvidence.get(key);
  return evidence && evidence.expiresAt > Date.now() ? evidence.support : 'unknown';
}

export function getUpstreamEndpointRuntimeStateSnapshot(input: EndpointRuntimeContext) {
  const capabilityProfile = buildEndpointCapabilityProfile(input);
  const enabled = shouldUseEndpointRuntimeMemory(capabilityProfile);
  const stateKey = buildEndpointRuntimeStateKey(input, capabilityProfile);
  const nowMs = Date.now();
  const state = endpointRuntimeStates.get(stateKey);
  const preferredEndpoint = (
    enabled
    && state?.preferredEndpoint
    && (state.preferredUpdatedAtMs + ENDPOINT_RUNTIME_PREFERRED_TTL_MS) > nowMs
    && !(
      typeof state.blockedUntilMsByEndpoint[state.preferredEndpoint] === 'number'
      && (state.blockedUntilMsByEndpoint[state.preferredEndpoint] as number) > nowMs
    )
  ) ? state.preferredEndpoint : null;

  return {
    enabled,
    stateKey,
    preferredEndpoint,
    blockedEndpoints: enabled
      ? (['chat', 'messages', 'responses'] as UpstreamEndpoint[]).filter((endpoint) => {
        const untilMs = state?.blockedUntilMsByEndpoint[endpoint];
        return typeof untilMs === 'number' && untilMs > nowMs;
      })
      : [],
  };
}

export function applyUpstreamEndpointRuntimePreference(
  candidates: UpstreamEndpoint[],
  input: PreferenceScope & { capabilityProfile: EndpointCapabilityProfile },
  nowMs = Date.now(),
): UpstreamEndpoint[] {
  if (!shouldUseEndpointRuntimeMemory(input.capabilityProfile)) {
    return candidates;
  }

  const key = buildEndpointRuntimeStateKey(input, input.capabilityProfile);
  const state = endpointRuntimeStates.get(key);
  if (!state || candidates.length <= 1) return candidates;

  const blocked = new Set<UpstreamEndpoint>();
  for (const endpoint of candidates) {
    const untilMs = state.blockedUntilMsByEndpoint[endpoint];
    if (typeof untilMs === 'number' && untilMs > nowMs) {
      blocked.add(endpoint);
    }
  }

  let next = candidates.filter((endpoint) => !blocked.has(endpoint));
  if (next.length === 0) {
    next = [...candidates];
  }

  const preferredFresh = (
    !!state.preferredEndpoint
    && (state.preferredUpdatedAtMs + ENDPOINT_RUNTIME_PREFERRED_TTL_MS) > nowMs
  );
  if (preferredFresh && state.preferredEndpoint && next.includes(state.preferredEndpoint)) {
    next = [
      state.preferredEndpoint,
      ...next.filter((endpoint) => endpoint !== state.preferredEndpoint),
    ];
  }

  if (preferredFresh || lastEndpointBlockUntilMs(state) > nowMs) {
    touchEndpointRuntimeState(state, nowMs);
  } else {
    endpointRuntimeStates.delete(key);
  }
  return next;
}

export function resetUpstreamEndpointRuntimeState(): void {
  endpointRuntimeStates.clear();
  nextEndpointSweepMs = Infinity;
  accountEndpointEvidence.clear();
}

export function recordUpstreamEndpointSuccess(input: EndpointObservation): UpstreamEndpointRuntimeMemoryWrite | null {
  const capabilityProfile = buildEndpointCapabilityProfile(input);
  if (!shouldUseEndpointRuntimeMemory(capabilityProfile)) return null;
  const nowMs = Date.now();
  recordAccountEvidence(input, capabilityProfile.modelKey, 'supported', nowMs + ENDPOINT_RUNTIME_PREFERRED_TTL_MS);
  if (!shouldRememberSuccessfulEndpoint(input)) return null;

  const key = buildEndpointRuntimeStateKey(input, capabilityProfile);
  const state = getOrCreateEndpointRuntimeState(key, nowMs);
  state.preferredEndpoint = input.endpoint;
  state.preferredUpdatedAtMs = nowMs;
  delete state.blockedUntilMsByEndpoint[input.endpoint];
  return {
    action: 'success',
    endpoint: input.endpoint,
    preferredEndpoint: input.endpoint,
    stateKey: key,
    timestampMs: nowMs,
  };
}

export function recordUpstreamEndpointFailure(input: EndpointObservation & {
  status: number;
  errorText?: string | null;
}): UpstreamEndpointRuntimeMemoryWrite | null {
  const capabilityProfile = buildEndpointCapabilityProfile(input);
  if (!shouldUseEndpointRuntimeMemory(capabilityProfile)) return null;
  const nowMs = Date.now();
  if (isEndpointRejection(input.endpoint, input.status, input.errorText)) {
    recordAccountEvidence(input, capabilityProfile.modelKey, 'unsupported', nowMs + ENDPOINT_RUNTIME_BLOCK_TTL_MS);
  }
  if (!shouldBlockEndpointByError(input.endpoint, input.status, input.errorText)) return null;

  const key = buildEndpointRuntimeStateKey(input, capabilityProfile);
  const state = getOrCreateEndpointRuntimeState(key, nowMs);
  state.blockedUntilMsByEndpoint[input.endpoint] = nowMs + ENDPOINT_RUNTIME_BLOCK_TTL_MS;

  const suggestedEndpoint = inferSuggestedEndpointFromError(input.endpoint, input.errorText);
  if (suggestedEndpoint && suggestedEndpoint !== input.endpoint) {
    state.preferredEndpoint = suggestedEndpoint;
    state.preferredUpdatedAtMs = nowMs;
    delete state.blockedUntilMsByEndpoint[suggestedEndpoint];
  }
  return {
    action: 'failure',
    endpoint: input.endpoint,
    blockedEndpoint: input.endpoint,
    preferredEndpoint: (
      suggestedEndpoint && suggestedEndpoint !== input.endpoint
        ? suggestedEndpoint
        : null
    ),
    stateKey: key,
    timestampMs: nowMs,
  };
}
