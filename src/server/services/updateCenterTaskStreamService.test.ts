import { EventEmitter } from 'node:events';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
const mocks = vi.hoisted(() => ({ get: vi.fn(), subscribe: vi.fn(), unsubscribe: vi.fn() }));
vi.mock('./backgroundTaskService.js', () => ({ getBackgroundTask: mocks.get, subscribeToBackgroundTaskLogs: mocks.subscribe }));
import { streamUpdateCenterTask, type SseRawResponse } from './updateCenterTaskStreamService.js';
import type { BackgroundTask } from './backgroundTaskService.js';
const running = { id: 'task', status: 'running', logs: [] } as unknown as BackgroundTask;
beforeEach(() => { vi.useFakeTimers(); vi.clearAllMocks(); mocks.get.mockReturnValue(running); mocks.subscribe.mockReturnValue(mocks.unsubscribe); });
afterEach(() => vi.useRealTimers());
function streams() {
  return { request: new EventEmitter(), raw: Object.assign(new EventEmitter(), { write: vi.fn(), end: vi.fn() }) as unknown as SseRawResponse };
}
describe('update center task SSE lifecycle', () => {
  it('removes timer, subscriber, and both close listeners on disconnect', () => {
    const { request, raw } = streams(); streamUpdateCenterTask('task', running, request, raw);
    expect(vi.getTimerCount()).toBe(1); raw.emit('close');
    expect(mocks.unsubscribe).toHaveBeenCalledOnce(); expect(vi.getTimerCount()).toBe(0);
    expect(request.listenerCount('close')).toBe(0); expect(raw.listenerCount('close')).toBe(0);
    mocks.subscribe.mock.calls[0][1]({ message: 'late' }); expect(raw.write).not.toHaveBeenCalled();
  });
  it('writes done once and releases resources when a task finishes', () => {
    const { request, raw } = streams(); streamUpdateCenterTask('task', running, request, raw);
    mocks.get.mockReturnValue({ ...running, status: 'succeeded' }); vi.advanceTimersByTime(100);
    expect(raw.write).toHaveBeenCalledOnce(); expect(raw.end).toHaveBeenCalledOnce();
    expect(mocks.unsubscribe).toHaveBeenCalledOnce(); expect(vi.getTimerCount()).toBe(0);
  });
  it('contains a write failure and removes its subscription', () => {
    const { request, raw } = streams(); vi.mocked(raw.write).mockImplementation(() => { throw new Error('closed'); });
    streamUpdateCenterTask('task', running, request, raw);
    expect(() => mocks.subscribe.mock.calls[0][1]({ message: 'entry' })).not.toThrow();
    expect(mocks.unsubscribe).toHaveBeenCalledOnce(); expect(vi.getTimerCount()).toBe(0);
  });
});
