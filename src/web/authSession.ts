import { resolveStorage, type RemovableStorage, type StorageLike } from './browser.js';

const AUTH_TOKEN_STORAGE_KEY = 'auth_token';
const AUTH_TOKEN_EXPIRES_AT_STORAGE_KEY = 'auth_token_expires_at';
export const AUTH_SESSION_DURATION_MS = 12 * 60 * 60 * 1000;

export type AuthStorage = StorageLike;

export type AuthSession = Readonly<{
  generation: number;
  token: string | null;
  expiresAt: number | null;
  signal: AbortSignal;
}>;

type SessionOwner = {
  snapshot: AuthSession;
  controller: AbortController;
  listeners: Set<() => void>;
};

let nextGeneration = 0;
const owners = new WeakMap<RemovableStorage, SessionOwner>();
const emptySession: AuthSession = {
  generation: 0,
  token: null,
  expiresAt: null,
  signal: new AbortController().signal,
};

function ownerFor(storage: RemovableStorage): SessionOwner {
  let owner = owners.get(storage);
  if (!owner) {
    const controller = new AbortController();
    owner = {
      snapshot: {
        generation: ++nextGeneration,
        token: null,
        expiresAt: null,
        signal: controller.signal,
      },
      controller,
      listeners: new Set(),
    };
    owners.set(storage, owner);
  }
  return owner;
}

function publishSession(
  storage: RemovableStorage,
  token: string | null,
  expiresAt: number | null,
  force = false,
): AuthSession {
  const owner = ownerFor(storage);
  if (
    !force &&
    owner.snapshot.token === token &&
    owner.snapshot.expiresAt === expiresAt
  )
    return owner.snapshot;
  const previous = owner.controller;
  owner.controller = new AbortController();
  owner.snapshot = {
    generation: ++nextGeneration,
    token,
    expiresAt,
    signal: owner.controller.signal,
  };
  // 先发布新代次，避免 abort 回调把旧请求误当成当前身份。
  previous.abort(new DOMException('登录会话已变更', 'AbortError'));
  for (const listener of [...owner.listeners]) listener();
  return owner.snapshot;
}

export function clearAuthSession(storage?: RemovableStorage | null): void {
  const target = resolveStorage(storage);
  if (!target) return;
  target.removeItem(AUTH_TOKEN_STORAGE_KEY);
  target.removeItem(AUTH_TOKEN_EXPIRES_AT_STORAGE_KEY);
  publishSession(target, null, null);
}

function readStoredSession(storage: AuthStorage) {
  try {
    return {
      token: storage.getItem(AUTH_TOKEN_STORAGE_KEY)?.trim() || null,
      expiresAt: storage.getItem(AUTH_TOKEN_EXPIRES_AT_STORAGE_KEY),
    };
  } catch {
    return null;
  }
}

export function persistAuthSession(
  storage: AuthStorage | null | undefined,
  token: string,
  ttlMs = AUTH_SESSION_DURATION_MS,
  nowMs = Date.now(),
): boolean {
  const target = resolveStorage(storage);
  if (!target) return false;

  const cleanToken = token.trim();
  if (!cleanToken) {
    clearAuthSession(target);
    return false;
  }

  const previous = readStoredSession(target);
  if (!previous) {
    publishSession(target, null, null);
    return false;
  }
  const expiresAt = nowMs + Math.max(1, Math.trunc(ttlMs));
  const expiry = String(expiresAt);
  try {
    // 另一标签页能看到每次写入。轮换时先撤下旧令牌，避免用新有效期重新验证旧身份。
    if (previous.token && previous.token !== cleanToken) target.removeItem(AUTH_TOKEN_STORAGE_KEY);
    // 先确认有效期已保存，防止残缺的会话被识别为没有有效期的旧版登录。
    target.setItem(AUTH_TOKEN_EXPIRES_AT_STORAGE_KEY, expiry);
    if (target.getItem(AUTH_TOKEN_EXPIRES_AT_STORAGE_KEY) === expiry) {
      target.setItem(AUTH_TOKEN_STORAGE_KEY, cleanToken);
    }
  } catch {
    // 配额耗尽时两次写入可能只完成了一次，以下面的实际结果为准。
  }
  const saved = readStoredSession(target);
  if (saved?.token === cleanToken && saved.expiresAt === expiry) {
    publishSession(target, cleanToken, expiresAt, true);
    return true;
  }

  // 只清掉旧身份或本次没写完的有效期。其他标签页刚写入的会话交给正常的读取流程。
  if (saved && (!saved.token || saved.token === previous.token) &&
    (saved.expiresAt === previous.expiresAt || saved.expiresAt === expiry)) {
    clearAuthSession(target);
  } else {
    publishSession(target, null, null);
  }
  return false;
}

export function getAuthSession(
  storage?: AuthStorage | null,
  nowMs = Date.now(),
): AuthSession {
  const target = resolveStorage(storage);
  if (!target) return emptySession;

  const stored = readStoredSession(target);
  if (!stored?.token) return publishSession(target, null, null);
  const { token, expiresAt: expiresAtRaw } = stored;

  if (!expiresAtRaw) {
    // Legacy migration: set a default TTL the first time we read an old session.
    persistAuthSession(target, token, AUTH_SESSION_DURATION_MS, nowMs);
    return ownerFor(target).snapshot;
  }

  const expiresAt = Number(expiresAtRaw);
  if (!Number.isFinite(expiresAt) || expiresAt <= nowMs) {
    clearAuthSession(target);
    return ownerFor(target).snapshot;
  }

  return publishSession(target, token, expiresAt);
}

export function getAuthToken(
  storage?: AuthStorage | null,
  nowMs = Date.now(),
): string | null {
  return getAuthSession(storage, nowMs).token;
}

export function isCurrentAuthSession(
  session: AuthSession,
  storage?: AuthStorage | null,
): boolean {
  return (
    !session.signal.aborted &&
    getAuthSession(storage).generation === session.generation
  );
}

export function clearAuthSessionIfCurrent(
  session: AuthSession,
  storage?: AuthStorage | null,
): boolean {
  if (!isCurrentAuthSession(session, storage)) return false;
  clearAuthSession(storage);
  return true;
}

export function subscribeAuthSession(
  listener: () => void,
  storage?: AuthStorage | null,
): () => void {
  const target = resolveStorage(storage);
  if (!target) return () => {};
  const owner = ownerFor(target);
  owner.listeners.add(listener);
  const onStorage = (event: StorageEvent) => {
    if (
      event.key === null ||
      event.key === AUTH_TOKEN_STORAGE_KEY ||
      event.key === AUTH_TOKEN_EXPIRES_AT_STORAGE_KEY
    ) {
      getAuthSession(target);
    }
  };
  if (typeof window !== 'undefined')
    window.addEventListener?.('storage', onStorage);
  return () => {
    owner.listeners.delete(listener);
    if (typeof window !== 'undefined')
      window.removeEventListener?.('storage', onStorage);
  };
}

export function hasValidAuthSession(
  storage?: AuthStorage | null,
  nowMs = Date.now(),
): boolean {
  return !!getAuthToken(storage, nowMs);
}
