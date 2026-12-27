import { expect, it } from 'vitest';
import type { InsightLog } from '../../../../api';
import { usageLog } from '@/demo/fixtures/usage';
import { settleAttempts } from './attempts';

const attempt = (id: number, changes: Partial<InsightLog> = {}): InsightLog => ({
  ...usageLog('Normal', 4), id, channelId: id, retryCount: id - 1,
  createdAt: new Date(Date.UTC(2026, 0, 1, 0, 0, id)).toISOString(),
  latencyMs: 1000, errorMessage: '[session:one]', ...changes,
});

it('同一次请求换两条通道时只把已被接手的失败记为重试，原记录和顺序不变', () => {
  const first = attempt(1);
  const rows = [attempt(3, { status: 'success', terminationReason: 'completed' }), attempt(2), first];
  const { logs, next } = settleAttempts(rows);
  expect(logs.map(({ id, status }) => [id, status])).toEqual([[3, 'success'], [2, 'retried'], [1, 'retried']]);
  expect(next.get(1)?.id).toBe(2);
  expect(next.get(2)?.id).toBe(3);
  expect(first.status).toBe('failed');
});

it('前后任一侧出现多个可能的匹配时，保留独立的失败', () => {
  for (const duplicate of [attempt(1, { id: 8 }), attempt(2, { id: 9 })]) {
    const rows = [attempt(1), attempt(2), duplicate];
    expect(settleAttempts(rows)).toEqual({ next: new Map(), logs: rows });
  }
});

it.each([
  [null, null],
  ['[session:one]', null],
  [null, '[session:one]'],
  ['[session: ]', '[session: ]'],
])('会话标识缺失（%s、%s）时，即使当前页只有一个接手候选也不关联', (previous, next) => {
  const rows = [
    attempt(2, { status: 'success', terminationReason: 'completed', errorMessage: next }),
    attempt(1, { errorMessage: previous }),
  ];
  expect(settleAttempts(rows)).toEqual({ next: new Map(), logs: rows });
});

it('同一会话内路由要一致，两侧都有下游路径时也要相同', () => {
  const first = attempt(1, { routeId: 7, errorMessage: '[session:one] [downstream:/v1/messages]' });
  const next = attempt(2, { routeId: 7, status: 'success', terminationReason: 'completed', errorMessage: first.errorMessage });
  expect(settleAttempts([first, next]).next.get(first.id)).toBe(next);
  expect(settleAttempts([first, { ...next, routeId: 8 }]).next.size).toBe(0);
  expect(settleAttempts([first, { ...next, errorMessage: '[session:one] [downstream:/v1/responses]' }]).next.size).toBe(0);
  expect(settleAttempts([first, { ...next, errorMessage: '[session:one]' }]).next.get(first.id)?.id).toBe(next.id);
});

it('不同会话、密钥、模型、相同通道和客户端断开都不能串在一起', () => {
  const unrelated = [
    { errorMessage: '[session:two]' }, { downstreamApiKeyId: 2 }, { modelRequested: 'other' },
    { channelId: 1 }, { retryCount: 2 }, { createdAt: '2026-01-01T00:00:11Z' },
  ];
  for (const change of unrelated) expect(settleAttempts([attempt(1), attempt(2, change)]).next.size).toBe(0);
  expect(settleAttempts([attempt(1, { terminationReason: 'client_abort' }), attempt(2)]).next.size).toBe(0);
});
