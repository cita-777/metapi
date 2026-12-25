import { useEffect, useRef, useState } from 'react';
import { api, type ProxyTestJobResponse, type ProxyTestRequestEnvelope } from '../../../../api';
import { getAuthSession, isCurrentAuthSession } from '../../../../authSession';
import { invalidateDomains } from '@/app/domainResources';
import { errorMessage } from './proxyError';

function pause(signal: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    const abort = () => {
      clearTimeout(timer);
      reject(new DOMException('已取消', 'AbortError'));
    };
    const timer = setTimeout(() => {
      signal.removeEventListener('abort', abort);
      resolve();
    }, 1200);
    if (signal.aborted) {
      abort();
      return;
    }
    signal.addEventListener('abort', abort, { once: true });
  });
}

export function useProxyExecution() {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<unknown>(null);
  const [error, setError] = useState('');
  const [job, setJob] = useState<ProxyTestJobResponse | null>(null);
  const [request, setRequest] = useState<ProxyTestRequestEnvelope | null>(null);
  const active = useRef<AbortController | null>(null);
  const mounted = useRef(true);
  const pendingJob = useRef<string | null>(null);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      active.current?.abort();
      const id = pendingJob.current;
      if (id) void api.deleteProxyTestJob(id).catch(() => undefined);
    };
  }, []);
  const run = async (envelope?: ProxyTestRequestEnvelope, resumeId?: string) => {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    const session = getAuthSession();
    const signal = AbortSignal.any([session.signal, controller.signal]);
    const current = () =>
      mounted.current && active.current === controller && isCurrentAuthSession(session);
    setRunning(true);
    setError('');
    setResult(null);
    setJob(null);
    setRequest(envelope ?? null);
    try {
      if (resumeId || envelope?.jobMode) {
        const created = resumeId
          ? await api.getProxyTestJob(resumeId, { signal })
          : await api.startProxyTestJob(envelope!, { signal });
        // 按编号查询的任务不是这里创建的，离开页面时不能删掉。
        const owned = !resumeId;
        if (!current()) {
          if (owned && created.status === 'pending')
            void api.deleteProxyTestJob(created.jobId).catch(() => undefined);
          return;
        }
        pendingJob.current = owned && created.status === 'pending' ? created.jobId : null;
        setJob(created);
        const state = { job: created };
        while (state.job.status === 'pending') {
          await pause(signal);
          if (document.visibilityState === 'hidden') continue;
          state.job = await api.getProxyTestJob(created.jobId, { signal });
          if (!current()) return;
          setJob(state.job);
        }
        pendingJob.current = null;
        if (state.job.status !== 'succeeded')
          throw new Error(errorMessage(state.job.error ?? state.job.status));
        if (current()) setResult(state.job.result);
        return;
      }
      if (!envelope) return;
      if (envelope.stream) {
        const events: unknown[] = [];
        // 事件来得很密，每一帧最多更新一次界面。
        let frame = 0;
        const show = () => {
          frame = 0;
          if (current()) setResult([...events]);
        };
        try {
          await api.consumeProxyTestEvents(envelope, {
            signal,
            onEvent: (event) => {
              events.push(event);
              frame ||= requestAnimationFrame(show);
              if (event && typeof event === 'object' && 'error' in event && event.error)
                throw new Error(errorMessage(event.error));
            },
          });
        } finally {
          cancelAnimationFrame(frame);
          if (events.length > 0) show();
        }
        return;
      }
      const response: unknown = await api.proxyTest(envelope, {
        signal,
        timeoutMs: 0,
      });
      if (current()) setResult(response);
    } catch (failure) {
      if (current())
        setError(
          controller.signal.aborted
            ? '请求已停止'
            : failure instanceof Error
              ? failure.message
              : '请求失败',
        );
    } finally {
      if (current()) setRunning(false);
      if (active.current === controller) active.current = null;
      invalidateDomains(['usage', 'downstreamKeys', 'routes'], session);
    }
  };
  const stop = async () => {
    const id = job?.status === 'pending' ? job.jobId : null;
    active.current?.abort();
    if (!id) return;
    pendingJob.current = null;
    try {
      await api.deleteProxyTestJob(id);
      if (mounted.current)
        setJob((current) => (current ? { ...current, status: 'cancelled' } : null));
    } catch (failure) {
      if (mounted.current)
        setError(failure instanceof Error ? failure.message : '后台任务取消失败');
    }
  };
  return { running, result, error, job, request, run, stop };
}
