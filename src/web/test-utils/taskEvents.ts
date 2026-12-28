import {
  backgroundTaskEventSchema,
  backgroundTaskSnapshotSchema,
  type BackgroundTaskSnapshot,
} from '../../shared/backgroundTaskEvents.js';

const at = '2026-01-01T00:00:00.000Z';
type Snapshot = Partial<Omit<BackgroundTaskSnapshot, 'result' | 'status'>> & { status?: string; result?: unknown };

export function taskSnapshot(id: string, overrides: Snapshot = {}): BackgroundTaskSnapshot {
  const status = overrides.status ?? 'succeeded';
  return backgroundTaskSnapshotSchema.parse({
    id, revision: 3, type: 'example', title: '任务', message: '', warning: null, error: null,
    result: null, createdAt: at, startedAt: at, updatedAt: at,
    finishedAt: status === 'succeeded' || status === 'failed' ? at : null,
    firstLogSeq: null, lastLogSeq: 0, logsTruncated: false, ...overrides, status,
  });
}

export function taskFrame(id: string, overrides: Snapshot = {}, messages: string[] = [], from = 1) {
  const logs = messages.map((message, index) => ({ seq: from + index, message, createdAt: at }));
  const snapshot = taskSnapshot(id, {
    firstLogSeq: logs[0]?.seq ?? null, lastLogSeq: logs.at(-1)?.seq ?? 0, logsTruncated: from > 1,
    ...overrides,
  });
  const event = backgroundTaskEventSchema.parse({ type: 'snapshot', snapshot, logs, logGap: from > 1 && snapshot.logsTruncated });
  return 'data: ' + JSON.stringify(event) + '\n\n';
}

export function taskStream(...frames: string[]) {
  return new Response('event: connected\ndata: {}\n\n' + frames.join(''), { headers: { 'content-type': 'text/event-stream' } });
}

export function taskReply(id: string, task: Snapshot) {
  return taskStream(taskFrame(id, task));
}

export function subscribedId({ query }: { query: URLSearchParams }): string {
  return JSON.parse(query.get('input')!).taskId;
}
