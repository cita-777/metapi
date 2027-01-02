import { describe, expect, it } from 'vitest';
import {
  AUTH_SESSION_DURATION_MS,
  clearAuthSession,
  getAuthToken,
  hasValidAuthSession,
  persistAuthSession,
  getAuthSession,
  isCurrentAuthSession,
  subscribeAuthSession,
  clearAuthSessionIfCurrent,
} from './authSession.js';

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem(key: string) {
      return store.has(key) ? store.get(key)! : null;
    },
    setItem(key: string, value: string) {
      store.set(key, value);
    },
    removeItem(key: string) {
      store.delete(key);
    },
  };
}

describe('authSession', () => {
  it('persists token with expiration and reads it before expiry', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'token-1', 60_000, 1_000);

    expect(getAuthToken(storage, 10_000)).toBe('token-1');
    expect(hasValidAuthSession(storage, 10_000)).toBe(true);
  });

  it('clears expired session automatically', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'token-2', 60_000, 1_000);

    expect(getAuthToken(storage, 100_000)).toBeNull();
    expect(hasValidAuthSession(storage, 100_000)).toBe(false);
  });

  it('supports explicit logout', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'token-3', AUTH_SESSION_DURATION_MS, 1_000);

    clearAuthSession(storage);

    expect(getAuthToken(storage, 2_000)).toBeNull();
  });

  it('aborts the old identity and keeps a late failure from clearing the new identity', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'token-a');
    const first = getAuthSession(storage);
    let changes = 0;
    const unsubscribe = subscribeAuthSession(() => { changes += 1; }, storage);
    persistAuthSession(storage, 'token-b');

    expect(first.signal.aborted).toBe(true);
    expect(isCurrentAuthSession(first, storage)).toBe(false);
    expect(clearAuthSessionIfCurrent(first, storage)).toBe(false);
    expect(getAuthToken(storage)).toBe('token-b');
    expect(changes).toBe(1);
    unsubscribe();
  });

  it('notifies listeners and aborts pending work on expiry', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'token', 100, 1000);
    const session = getAuthSession(storage, 1050);
    let changes = 0;
    const unsubscribe = subscribeAuthSession(() => { changes += 1; }, storage);
    expect(getAuthSession(storage, 1100).token).toBeNull();
    expect(session.signal.aborted).toBe(true);
    expect(changes).toBe(1);
    unsubscribe();
  });

  it('keeps snapshots stable until the stored session changes', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'token');
    const first = getAuthSession(storage);
    expect(getAuthSession(storage)).toBe(first);
    storage.setItem('auth_token', 'different-tab-token');
    expect(getAuthSession(storage).generation).toBeGreaterThan(first.generation);
    expect(first.signal.aborted).toBe(true);
  });

  it('assigns a new generation when the same token is signed in again', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'same-token');
    const previous = getAuthSession(storage);
    persistAuthSession(storage, 'same-token');
    expect(getAuthSession(storage).generation).not.toBe(previous.generation);
    expect(clearAuthSessionIfCurrent(previous, storage)).toBe(false);
    expect(getAuthToken(storage)).toBe('same-token');
  });

  it('写入期间另一个标签页完成登录时，保留对方的身份与有效期', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'first', 1000, 0);
    const first = getAuthSession(storage, 1);
    const write = storage.setItem;
    storage.setItem = (key, value) => {
      write(key, value);
      if (key === 'auth_token') {
        write('auth_token', 'other-tab');
        write('auth_token_expires_at', '3000');
      }
    };
    expect(persistAuthSession(storage, 'second', 2000, 0)).toBe(false);
    expect(first.signal.aborted).toBe(true);
    expect(getAuthSession(storage, 2)).toMatchObject({ token: 'other-tab', expiresAt: 3000 });
  });

  it('轮换期间另一页不会读到使用新有效期的旧令牌', () => {
    const storage = createMemoryStorage();
    persistAuthSession(storage, 'old', 1000, 0);
    const observed: string[] = [];
    const write = storage.setItem;
    storage.setItem = (key, value) => {
      write(key, value);
      const current = storage.getItem('auth_token');
      if (current) observed.push(`${current}/${storage.getItem('auth_token_expires_at')}`);
    };
    persistAuthSession(storage, 'new', 2000, 0);
    expect(observed).not.toContain('old/2000');
    expect(getAuthSession(storage, 1)).toMatchObject({ token: 'new', expiresAt: 2000 });
  });

  it('保存失败后读到的状态已过期时，不会清掉另一页刚完成的登录', () => {
    const otherTab = createMemoryStorage();
    let failed = false;
    const storage = {
      ...otherTab,
      setItem(key: string, value: string) {
        if (key === 'auth_token') {
          failed = true;
          throw new DOMException('full', 'QuotaExceededError');
        }
        otherTab.setItem(key, value);
      },
      getItem(key: string) {
        const value = otherTab.getItem(key);
        if (failed && key === 'auth_token_expires_at') {
          failed = false;
          persistAuthSession(otherTab, 'other', 3000, 0);
        }
        return value;
      },
    };
    expect(persistAuthSession(storage, 'first', 2000, 0)).toBe(false);
    expect(getAuthSession(otherTab, 1)).toMatchObject({ token: 'other', expiresAt: 3000 });
  });
});
