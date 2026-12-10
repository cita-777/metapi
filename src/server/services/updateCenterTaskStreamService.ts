import type { EventEmitter } from 'node:events';
import { getBackgroundTask, subscribeToBackgroundTaskLogs, type BackgroundTask } from './backgroundTaskService.js';

export type SseRawResponse = NodeJS.WritableStream & {
  writableEnded?: boolean;
  destroyed?: boolean;
  closed?: boolean;
};

function isSseResponseClosed(raw: SseRawResponse): boolean {
  return raw.writableEnded === true || raw.destroyed === true || raw.closed === true;
}

export function writeSseEvent(
  reply: { raw: SseRawResponse },
  event: string,
  data: unknown,
): boolean {
  if (isSseResponseClosed(reply.raw)) return false;
  try {
    reply.raw.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    return true;
  } catch (error) {
    console.warn('[UpdateCenter] 任务事件流写入失败', error);
    return false;
  }
}

function endSseResponse(raw: SseRawResponse): void {
  if (isSseResponseClosed(raw)) return;
  try {
    raw.end();
  } catch (error) {
    console.warn('[UpdateCenter] 任务事件流关闭失败', error);
  }
}

function isTerminalTask(status: string): boolean {
  return status !== 'pending' && status !== 'running';
}

export function streamUpdateCenterTask(taskId: string, task: BackgroundTask, request: EventEmitter, raw: SseRawResponse): void {
  let streamClosed = false;
  let interval: ReturnType<typeof setInterval> | null = null;
  let unsubscribe: (() => void) | null = null;

  function cleanupStream(): void {
    if (interval) {
      clearInterval(interval);
      interval = null;
    }
    if (unsubscribe) {
      unsubscribe();
      unsubscribe = null;
    }
    request.off('close', onClientClosed);
    raw.off('close', onClientClosed);
  }

  function onClientClosed(): void {
    streamClosed = true;
    cleanupStream();
  }

  request.on('close', onClientClosed);
  raw.on('close', onClientClosed);

  const writeDone = () => {
    if (streamClosed) return;
    streamClosed = true;
    const latest = getBackgroundTask(taskId);
    cleanupStream();
    if (writeSseEvent({ raw }, 'done', { status: latest?.status || 'unknown' })) {
      endSseResponse(raw);
    }
  };
  for (const entry of task.logs) {
    if (!writeSseEvent({ raw }, 'log', entry)) {
      onClientClosed();
      return;
    }
  }
  if (isTerminalTask(task.status)) {
    writeDone();
    return;
  }

  unsubscribe = subscribeToBackgroundTaskLogs(taskId, (entry) => {
    if (streamClosed || writeSseEvent({ raw }, 'log', entry)) return;
    onClientClosed();
  });
  interval = setInterval(() => {
    if (streamClosed) return;
    const latest = getBackgroundTask(taskId);
    if (!latest || isTerminalTask(latest.status)) {
      writeDone();
    }
  }, 25);
  interval.unref();
}
