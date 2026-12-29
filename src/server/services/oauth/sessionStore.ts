import { randomBytes, randomUUID, webcrypto } from 'node:crypto';
import type { OAuthSessionEvent, OAuthSessionSnapshot } from '../../../shared/oauthSession.js';
import { nowIso } from '../../shared/dateTime.js';
import type { OAuthProviderExchangeResult } from './providers.js';

type SessionInput = {
  provider: string;
  redirectUri: string;
  rebindAccountId?: number;
  rebindIdentityRevision?: number;
  bindingFingerprint?: string;
  /** 新建不能以同名覆盖已有连接，重绑只能轮换同一主体的凭据。 */
  intent?: 'create' | 'rebind';
  identityChange?: { accountId: number; siteId: number; expectedRevision: number; adminFingerprint: string };
  initialStatus?: 'active' | 'disabled';
  projectId?: string;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
};

export type OAuthSessionStatus = OAuthSessionSnapshot['status'];
type Success = Pick<Extract<OAuthSessionSnapshot, { status: 'success' }>, 'accountId' | 'siteId' | 'identityRevision'>;
type FailureCode = Extract<OAuthSessionSnapshot, { status: 'error' }>['code'];

/** 仅供交换凭据和提交身份使用，不能直接作为管理端响应。 */
export type OAuthSessionRecord = SessionInput & Partial<Success> & {
  sessionId: string;
  revision: number;
  state: string;
  status: OAuthSessionStatus;
  codeVerifier: string;
  createdAt: string;
  updatedAt: string;
  expiresAt: string;
  error?: string;
  failureCode?: FailureCode;
  preparedExchange?: OAuthProviderExchangeResult;
  exchangeInFlight?: boolean;
};

const SESSION_TTL_MS = 10 * 60 * 1000;
const byState = new Map<string, OAuthSessionRecord>();
const byId = new Map<string, OAuthSessionRecord>();

export type OauthRecovery = {
  accountId: number;
  identityRevision: number;
  identityFingerprint: string;
  created: boolean;
  sessionInvalid: boolean;
};

// 进入写入阶段后，授权可能先于回滚到期。只留下只读进度和短期恢复证据，
// 不持有 state、授权材料或可用于再次回填、确认的会话对象。
type CallbackProgress = {
  snapshot: OAuthSessionSnapshot;
  recovery?: OauthRecovery;
  discardAt?: number;
};
const callbackProgress = new Map<string, CallbackProgress>();

export function trackOauthCallback(session: OAuthSessionRecord) {
  if (session.provider !== 'codex' || session.identityChange) return;
  const { sessionId } = session;
  const pending = { snapshot: snapshot(session) };
  callbackProgress.set(sessionId, pending);
  return (recovery?: OauthRecovery) => {
    if (callbackProgress.get(sessionId) !== pending) return;
    if (!recovery) callbackProgress.delete(sessionId);
    else callbackProgress.set(sessionId, {
      snapshot: {
        ...pending.snapshot, updatedAt: nowIso(), revision: pending.snapshot.revision + 1,
        status: 'error', code: 'authorization_failed',
      },
      recovery, discardAt: Date.now() + SESSION_TTL_MS,
    });
    if (!byId.has(sessionId)) {
      const result = getOauthCallbackProgress(sessionId);
      for (const listener of listeners.get(sessionId) ?? []) {
        listener.send(result ? { type: 'snapshot', session: result.snapshot } : { type: 'not_found' });
      }
    }
  };
}

export function getOauthCallbackProgress(sessionId: string) {
  const result = callbackProgress.get(sessionId);
  if (result?.discardAt === undefined || result.discardAt > Date.now()) return result;
  callbackProgress.delete(sessionId);
}

type Subscription = {
  send(event: OAuthSessionEvent): void;
  unsubscribe(): void;
};
const listeners = new Map<string, Set<Subscription>>();
const timers = new Map<string, ReturnType<typeof setTimeout>>();

export async function createPkceChallenge(codeVerifier: string): Promise<string> {
  const digest = await webcrypto.subtle.digest('SHA-256', Buffer.from(codeVerifier, 'utf8'));
  return Buffer.from(digest).toString('base64url');
}

function snapshot(record: OAuthSessionRecord): OAuthSessionSnapshot {
  const { sessionId, provider, revision, createdAt, updatedAt, expiresAt, status } = record;
  const base = { sessionId, provider, revision, createdAt, updatedAt, expiresAt };
  if (status === 'success') {
    return { ...base, status, accountId: record.accountId!, siteId: record.siteId!, identityRevision: record.identityRevision! };
  }
  if (status === 'error') return { ...base, status, code: record.failureCode! };
  return { ...base, status };
}

function clearExpiry(sessionId: string) {
  clearTimeout(timers.get(sessionId));
  timers.delete(sessionId);
}

function scheduleExpiry(sessionId: string, expiresAt: string) {
  const timer = setTimeout(() => {
    const record = getOauthSessionById(sessionId);
    // 系统时间调整或回调提前到达时，仍按会话的绝对截止时间通知。
    if (record && listeners.has(sessionId)) scheduleExpiry(sessionId, record.expiresAt);
  }, Date.parse(expiresAt) - Date.now());
  timer.unref();
  timers.set(sessionId, timer);
}

function current(record: OAuthSessionRecord | undefined) {
  if (!record) return null;
  if (Date.parse(record.expiresAt) > Date.now()) return record;
  byId.delete(record.sessionId);
  byState.delete(record.state);
  clearExpiry(record.sessionId);
  if (!getOauthCallbackProgress(record.sessionId)) {
    for (const listener of listeners.get(record.sessionId) ?? []) listener.send({ type: 'not_found' });
  }
  return null;
}

export function createOauthSession(input: SessionInput): OAuthSessionRecord {
  for (const record of byId.values()) current(record);
  for (const key of callbackProgress.keys()) getOauthCallbackProgress(key);
  const createdAt = nowIso();
  const record: OAuthSessionRecord = {
    ...input, status: 'pending', revision: 1, sessionId: randomUUID(),
    state: randomBytes(24).toString('base64url'), codeVerifier: randomBytes(48).toString('base64url'),
    createdAt, updatedAt: createdAt, expiresAt: new Date(Date.now() + SESSION_TTL_MS).toISOString(),
  };
  byId.set(record.sessionId, record);
  byState.set(record.state, record);
  return record;
}

/** @internal 提供方回调使用，包含交换凭据。 */
export function getOauthSession(state: string) {
  return current(byState.get(state));
}

/** @internal 人工回填和提交使用。管理端查询只允许 getOauthSessionSnapshot。 */
export function getOauthSessionById(sessionId: string) {
  return current(byId.get(sessionId));
}

export function getOauthSessionSnapshot(sessionId: string) {
  const record = getOauthSessionById(sessionId);
  return record && snapshot(record);
}

type Transition =
  | { status: 'prepared'; preparedExchange: OAuthProviderExchangeResult }
  | ({ status: 'success' } & Success)
  | { status: 'error'; error: string; failureCode: FailureCode };

function transition(state: string, next: Transition) {
  const record = getOauthSession(state);
  if (!record || record.status === 'success' || record.status === 'error'
    || (record.status === 'prepared' && next.status === 'prepared')) return null;

  Object.assign(record, next, { updatedAt: nowIso(), revision: record.revision + 1 });
  record.codeVerifier = '';
  if (next.status !== 'prepared') {
    delete record.preparedExchange;
    clearExpiry(record.sessionId);
  }
  for (const listener of listeners.get(record.sessionId) ?? []) {
    listener.send({ type: 'snapshot', session: snapshot(record) });
  }
  return record;
}

export function markOauthSessionPrepared(state: string, preparedExchange: OAuthProviderExchangeResult) {
  return transition(state, { status: 'prepared', preparedExchange });
}

export function markOauthSessionSuccess(state: string, { accountId, siteId, identityRevision }: Success) {
  return transition(state, { status: 'success', accountId, siteId, identityRevision });
}

export function markOauthSessionError(state: string, error: string, failureCode: FailureCode = 'authorization_failed') {
  return transition(state, { status: 'error', failureCode, error: error.trim() || 'OAuth 授权失败' });
}

/** 每位观察者有独立的发送队列。取消只停止观察，不中断已发出的授权请求。 */
export function subscribeOauthSession(
  sessionId: string,
  listener: (event: OAuthSessionEvent) => void | Promise<void>,
  { signal, afterRevision = 0 }: { signal?: AbortSignal; afterRevision?: number } = {},
) {
  if (signal?.aborted) return () => {};
  const group = listeners.get(sessionId) ?? new Set<Subscription>();
  let closed = false;
  let terminal = false;
  let revision = afterRevision;
  let delivery = Promise.resolve();
  const unsubscribe = () => {
    if (closed) return;
    closed = true;
    signal?.removeEventListener('abort', unsubscribe);
    group.delete(subscription);
    if (!group.size) {
      listeners.delete(sessionId);
      clearExpiry(sessionId);
    }
  };
  const subscription: Subscription = {
    unsubscribe,
    send(event) {
      if (closed || terminal) return;
      terminal = event.type === 'not_found' || event.session.status === 'success' || event.session.status === 'error';
      if (event.type === 'snapshot') {
        if (!terminal && event.session.revision <= revision) return;
        revision = event.session.revision;
      }
      const last = terminal;
      delivery = delivery.then(async () => {
        if (closed) return;
        await listener(event);
        if (last) unsubscribe();
      }).catch(unsubscribe);
    },
  };
  listeners.set(sessionId, group);
  group.add(subscription);
  signal?.addEventListener('abort', unsubscribe, { once: true });
  const session = getOauthSessionSnapshot(sessionId) ?? getOauthCallbackProgress(sessionId)?.snapshot;
  subscription.send(session ? { type: 'snapshot', session } : { type: 'not_found' });
  // 每个被观察的会话只有一个到期通知。无人观察时沿用读写时清理，无轮询。
  if (session && byId.has(sessionId) && !terminal && !timers.has(sessionId)) {
    scheduleExpiry(sessionId, session.expiresAt);
  }
  return unsubscribe;
}

export function getOauthSessionStats() {
  let count = 0;
  for (const group of listeners.values()) count += group.size;
  return { sessions: byId.size, listeners: count, timers: timers.size };
}

export function shutdownOauthSessions() {
  for (const group of listeners.values()) {
    for (const subscription of group) subscription.unsubscribe();
  }
  byId.clear();
  byState.clear();
  callbackProgress.clear();
}
