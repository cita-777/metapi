import type { EventEmitter } from 'node:events';
import { subscribeToBackgroundTask, type BackgroundTask } from './backgroundTaskService.js';
import { BACKGROUND_TASK_LOG_LIMIT, isTerminalBackgroundTask, type BackgroundTaskLogEntry } from '../../shared/backgroundTaskEvents.js';

export type SseRawResponse = NodeJS.WritableStream & {
  writableEnded?: boolean;
  destroyed?: boolean;
  closed?: boolean;
  writableNeedDrain?: boolean;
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
  } catch {
    console.warn('[UpdateCenter] 任务事件流写入失败');
    return false;
  }
}

function endSseResponse(raw: SseRawResponse): void {
  if (isSseResponseClosed(raw)) return;
  try {
    raw.end();
  } catch {
    console.warn('[UpdateCenter] 任务事件流关闭失败');
  }
}

export function streamUpdateCenterTask(taskId: string, _task: BackgroundTask, request: EventEmitter, raw: SseRawResponse): void {
  if (isSseResponseClosed(raw)) return;
  const controller = new AbortController();
  const { signal } = controller;
  const pending: BackgroundTaskLogEntry[] = [];
  const onClientClosed = () => controller.abort();
  const stopWriting = () => {
    controller.abort();
    endSseResponse(raw);
  };
  // 普通进度等待 drain。终态最多再交给响应一个日志窗口，随后 end 负责冲刷并关闭。
  const flush = (finishing = false) => {
    while (!signal.aborted && pending.length && (finishing || !raw.writableNeedDrain)) {
      if (!writeSseEvent({ raw }, 'log', pending.shift())) return stopWriting();
    }
  };
  request.on('close', onClientClosed);
  raw.on('close', onClientClosed);
  raw.on('error', onClientClosed);
  raw.on('drain', flush);

  // 路由检查存在性后任务可能已更新，回放与实时日志均从订阅取得。
  subscribeToBackgroundTask(taskId, event => {
    if (event.type === 'snapshot') {
      // 积压超限只中断读流。即使正在等 drain，也交给响应最后一帧说明原因，由 end 冲刷。
      if (pending.length + event.logs.length > BACKGROUND_TASK_LOG_LIMIT) {
        writeSseEvent({ raw }, 'error', { code: 'log_backpressure' });
        return stopWriting();
      }
      if (event.logGap && !writeSseEvent({ raw }, 'log-gap', { firstLogSeq: event.snapshot.firstLogSeq })) {
        return stopWriting();
      }
      pending.push(...event.logs);
      const terminal = isTerminalBackgroundTask(event.snapshot.status);
      flush(terminal);
      if (!terminal) return;
    }
    const status = event.type === 'snapshot' ? event.snapshot.status : 'unknown';
    if (!signal.aborted && !writeSseEvent({ raw }, 'done', { status })) stopWriting();
  }, {
    signal,
    onComplete() {
      request.off('close', onClientClosed);
      raw.off('close', onClientClosed);
      raw.off('error', onClientClosed);
      raw.off('drain', flush);
      if (!signal.aborted) endSseResponse(raw);
    },
  });
}
