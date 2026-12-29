import { useEffect, useRef, useState } from 'react';
import { stopPlaygroundExecution, type PlaygroundOwnership } from '../../../../../shared/playgroundJobs.js';
import type { PlaygroundSnapshot } from '../../../../../shared/playgroundResults';
import { api, type ProxyTestRequestEnvelope } from '../../../../api';
import { getAuthSession, isCurrentAuthSession, type AuthSession } from '../../../../authSession';
import { TaskUnverifiedError } from '../../../../domain/taskSubscription';
import { invalidateDomains } from '@/app/domainResources';

type Execution = {
  reader: AbortController;
  session: AuthSession;
  ownership: PlaygroundOwnership;
  cancelling: boolean;
  creating: boolean;
};

export function useProxyExecution() {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<unknown>(null);
  const [error, setError] = useState('');
  const [job, setJob] = useState<PlaygroundSnapshot | null>(null);
  const [request, setRequest] = useState<ProxyTestRequestEnvelope | null>(null);
  const [canCancel, setCanCancel] = useState(false);
  const active = useRef<Execution | null>(null);
  const current = (execution: Execution) =>
    active.current === execution && isCurrentAuthSession(execution.session);

  const finishJob = async (
    execution: Execution,
    snapshot: PlaygroundSnapshot,
    detail?: Awaited<ReturnType<typeof api.playground.read>>,
  ) => {
    // 取消和自然结束都以服务端的终态为准。此后这页只有读取权限，离页无需再取消。
    execution.ownership = { kind: 'recovered', jobId: snapshot.jobId };
    setJob(snapshot);
    if (snapshot.status === 'expired') throw new TaskUnverifiedError();
    if (snapshot.status === 'failed') throw new Error(snapshot.message || '代理请求失败');
    if (snapshot.status !== 'succeeded' && snapshot.status !== 'incomplete') return;
    const signal = AbortSignal.any([execution.reader.signal, execution.session.signal]);
    const receipt = detail ?? await api.playground.read(snapshot.jobId, { signal });
    if (signal.aborted || !current(execution)) return;
    if (receipt.snapshot.revision !== snapshot.revision || receipt.snapshot.status !== snapshot.status)
      throw new TaskUnverifiedError();
    setResult(receipt.result ?? null);
    if (snapshot.status === 'incomplete') setError('上游返回的内容不完整');
  };

  const stopExecution = async (execution: Execution) => {
    if (execution.cancelling) return;
    const { ownership, reader, session } = execution;
    if (ownership.kind !== 'page-owned') {
      reader.abort();
      if (current(execution)) {
        setRunning(false);
        if (ownership.kind === 'foreground') setError('请求已停止');
        else setJob(null);
        if (!execution.creating) active.current = null;
      }
      return;
    }
    execution.cancelling = true;
    if (current(execution)) setCanCancel(false);
    try {
      await stopPlaygroundExecution(ownership, reader, async input => {
        if (!isCurrentAuthSession(session)) return;
        const snapshot = await api.playground.cancel(input, { signal: session.signal });
        if (!current(execution)) return;
        execution.cancelling = false;
        // 取消已经中止旧订阅。如果作业先完成，单独读取结果，不能再提交作业。
        execution.reader = new AbortController();
        setError('');
        await finishJob(execution, snapshot);
        if (!current(execution)) return;
        setRunning(false);
        active.current = null;
      });
    } catch (failure) {
      if (current(execution)) {
        setRunning(false);
        setError(failure instanceof Error ? failure.message : '后台任务取消失败');
        if (execution.ownership.kind === 'page-owned') setCanCancel(true);
        else active.current = null;
      }
    } finally {
      execution.cancelling = false;
    }
  };

  useEffect(() => () => {
    const execution = active.current;
    active.current = null;
    // 取消被拒后只允许手动重试，卸载不再发一次。
    if (execution && !execution.reader.signal.aborted) void stopExecution(execution);
  }, []);

  const run = async (envelope?: ProxyTestRequestEnvelope, resumeId?: string) => {
    const previous = active.current;
    if (previous?.cancelling || (previous && !previous.reader.signal.aborted && !canCancel)) return;
    const session = getAuthSession();
    const reader = new AbortController();
    const execution: Execution = {
      reader, session, cancelling: false, creating: !resumeId && !!envelope?.jobMode,
      ownership: resumeId ? { kind: 'recovered', jobId: resumeId } : { kind: 'foreground' },
    };
    active.current = execution;
    const signal = AbortSignal.any([session.signal, reader.signal]);
    const observing = () => current(execution) && !signal.aborted;
    setRunning(true);
    setCanCancel(false);
    setError('');
    setResult(null);
    setJob(null);
    setRequest(envelope ?? null);
    let pending = false;
    try {
      if (resumeId || envelope?.jobMode) {
        let snapshot: PlaygroundSnapshot;
        let detail;
        if (resumeId) {
          detail = await api.playground.read(resumeId, { signal });
          snapshot = detail.snapshot;
        } else {
          // 停止可能早于创建回执。仍接收一次回执以释放本页拥有的作业，不能中止后重新创建。
          const created = await api.playground.start(envelope!, { signal: session.signal });
          execution.creating = false;
          execution.ownership = created.ownership;
          snapshot = created.snapshot;
          if (!observing()) {
            if (current(execution)) setJob(snapshot);
            await stopExecution(execution);
            return;
          }
        }
        if (!observing()) return;
        if (snapshot.status === 'pending') {
          setJob(snapshot);
          pending = true;
          snapshot = await api.playground.watch(snapshot, signal);
          if (!observing()) return;
          pending = false;
          detail = undefined;
        }
        await finishJob(execution, snapshot, detail);
        return;
      }
      if (!envelope) return;
      if (envelope.stream) {
        const events: unknown[] = [];
        // 事件来得很密，每一帧最多更新一次界面。
        let frame = 0;
        const show = () => {
          frame = 0;
          if (observing()) setResult([...events]);
        };
        try {
          await api.playground.stream(envelope, {
            signal,
            onEvent: event => {
              events.push(event);
              frame ||= requestAnimationFrame(show);
            },
          });
        } finally {
          cancelAnimationFrame(frame);
          if (events.length > 0) show();
        }
        return;
      }
      const response = await api.playground.run(envelope, { signal, timeoutMs: 0 });
      if (observing()) {
        setResult(response.result);
        if (response.status === 'incomplete') setError('上游返回的内容不完整');
      }
    } catch (failure) {
      if (current(execution) && execution.creating && reader.signal.aborted) {
        setError(new TaskUnverifiedError().message);
        active.current = null;
      } else if (observing()) setError(failure instanceof Error ? failure.message : '请求失败');
    } finally {
      if (observing()) {
        setRunning(false);
        // 断线只停止观察。仍可主动取消本页创建的作业。
        if (pending && execution.ownership.kind === 'page-owned') setCanCancel(true);
        else active.current = null;
      }
      invalidateDomains(['usage', 'downstreamKeys', 'routes'], session);
    }
  };
  const stop = () => active.current && stopExecution(active.current);
  return { running, result, error, job, request, run, stop, canCancel };
}
