import {
  useCallback,
  useEffect,
  useRef,
  useState,
  useSyncExternalStore,
} from 'react';
import { api, ApiError, type AuthInfo } from '../../../api';
import {
  clearAuthSession,
  getAuthSession,
  isCurrentAuthSession,
  persistAuthSession,
  subscribeAuthSession,
} from '../../../authSession';
import { isAbortError } from '../../../components/useAsyncResource';
import { resolveLoginErrorMessage } from '../../../loginError';

function authFailureMessage(error: unknown): string {
  if (error instanceof ApiError) {
    const known = resolveLoginErrorMessage(error.status, error.message);
    return error.status === 403 && known === '登录失败，请检查服务状态'
      ? error.message
      : known;
  }
  if (error instanceof Error && error.name === 'TimeoutError')
    return error.message;
  return '无法连接到服务器';
}

export function useAdminSession() {
  const session = useSyncExternalStore(
    subscribeAuthSession,
    getAuthSession,
    getAuthSession,
  );
  const [validated, setValidated] = useState<{
    generation: number;
    info: AuthInfo;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [checking, setChecking] = useState(!!session.token);
  const [submitting, setSubmitting] = useState(false);
  const [retryId, setRetryId] = useState(0);
  const approvedGeneration = useRef<number | null>(null);
  const loginAttempt = useRef(0);
  const loginController = useRef<AbortController | null>(null);
  const mounted = useRef(false);

  const cancelLogin = useCallback(() => {
    loginAttempt.current += 1;
    loginController.current?.abort();
    loginController.current = null;
    setSubmitting(false);
    setError(null);
  }, []);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      loginAttempt.current += 1;
      loginController.current?.abort();
    };
  }, []);

  useEffect(() => {
    const token = session.token;
    if (!token) {
      // 主动退出时会先清掉这个标记；还留着就是用着用着失效了，要说一声为什么回到登录页。
      if (approvedGeneration.current !== null) setError('登录已失效，请重新登录');
      approvedGeneration.current = null;
      setValidated(null);
      setChecking(false);
      return;
    }
    if (approvedGeneration.current === session.generation) return;
    const controller = new AbortController();
    let active = true;
    setChecking(true);
    setError(null);
    queueMicrotask(() => {
      if (!active) return;
      void api
        // 先像手动登录一样验证。由本次检查展示拒绝原因，再清除对应的旧会话。
        .credentials.validate(token, { signal: controller.signal })
        .then((info) => {
          if (!active || !isCurrentAuthSession(session)) return;
          approvedGeneration.current = session.generation;
          setValidated({ generation: session.generation, info });
        })
        .catch((cause: unknown) => {
          if (!active || !isCurrentAuthSession(session) || isAbortError(cause)) return;
          setError(authFailureMessage(cause));
          if (cause instanceof ApiError && cause.rejectsSession) clearAuthSession();
        })
        .finally(() => {
          if (active) setChecking(false);
        });
    });
    return () => {
      active = false;
      controller.abort();
    };
  }, [session, retryId]);

  useEffect(() => {
    if (!session.token || session.expiresAt === null) return;
    const checkExpiry = () => {
      getAuthSession();
    };
    const timer = setTimeout(
      checkExpiry,
      Math.max(0, session.expiresAt - Date.now()),
    );
    if (typeof window !== 'undefined')
      window.addEventListener('focus', checkExpiry);
    return () => {
      clearTimeout(timer);
      if (typeof window !== 'undefined')
        window.removeEventListener('focus', checkExpiry);
    };
  }, [session]);

  const login = useCallback(
    async (input: string) => {
      cancelLogin();
      const token = input.trim();
      if (!token) {
        setError('请输入管理员令牌');
        return false;
      }
      const before = getAuthSession();
      const id = loginAttempt.current;
      const controller = new AbortController();
      loginController.current = controller;
      setSubmitting(true);
      try {
        const info = await api.credentials.validate(token, {
          signal: controller.signal,
        });
        if (
          !mounted.current ||
          controller.signal.aborted ||
          id !== loginAttempt.current ||
          !isCurrentAuthSession(before)
        )
          return false;
        if (!persistAuthSession(undefined, token)) {
          setError('无法保存登录信息，请检查浏览器存储权限和剩余空间');
          return false;
        }
        const next = getAuthSession();
        if (next.token !== token) return false;
        approvedGeneration.current = next.generation;
        setValidated({ generation: next.generation, info });
        setChecking(false);
        return true;
      } catch (cause) {
        if (
          mounted.current &&
          id === loginAttempt.current &&
          !isAbortError(cause)
        )
          setError(authFailureMessage(cause));
        return false;
      } finally {
        if (mounted.current && id === loginAttempt.current) {
          setSubmitting(false);
          loginController.current = null;
        }
      }
    },
    [cancelLogin],
  );

  const logout = useCallback(() => {
    cancelLogin();
    approvedGeneration.current = null;
    setValidated(null);
    clearAuthSession();
  }, [cancelLogin]);

  return {
    session,
    authInfo:
      validated?.generation === session.generation ? validated.info : null,
    status: !session.token
      ? ('login' as const)
      : validated?.generation === session.generation
        ? ('authenticated' as const)
        : checking
          ? ('checking' as const)
          : ('error' as const),
    submitting,
    error,
    login,
    logout,
    cancelLogin,
    retry: () => {
      setChecking(true);
      setRetryId((value) => value + 1);
    },
  };
}
