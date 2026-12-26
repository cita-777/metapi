import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const cronStopMock = vi.fn();
const scheduleMock = vi.fn((_cronExpr: string, _task: () => Promise<void>) => ({
  stop: cronStopMock,
}));
const validateMock = vi.fn(() => true);
const allMock = vi.fn();
const rowsMock = vi.fn();
const reminderMock = vi.fn();

vi.mock('node-cron', () => ({
  default: {
    schedule: scheduleMock,
    validate: validateMock,
  },
}));

vi.mock('../db/index.js', () => {
  const queryChain = {
    where: () => queryChain,
    get: () => undefined,
    all: () => rowsMock(),
    from: () => queryChain,
    innerJoin: () => queryChain,
  };

  return {
    db: {
      select: () => queryChain,
    },
    schema: {
      settings: { key: 'key' },
      accounts: { checkinEnabled: 'checkinEnabled', status: 'status' },
      sites: { id: 'id' },
    },
  };
});

vi.mock('./checkinService.js', () => ({
  checkinAll: (...args: unknown[]) => allMock(...args),
}));

vi.mock('./manualCheckinReminderService.js', () => ({
  sendDailyManualCheckinReminder: (...args: unknown[]) => reminderMock(...args),
}));

describe('checkinScheduler', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    cronStopMock.mockReset();
    scheduleMock.mockClear();
    validateMock.mockClear();
    allMock.mockReset().mockResolvedValue([]);
    rowsMock.mockReset().mockReturnValue([]);
    reminderMock.mockReset().mockResolvedValue(undefined);
  });

  afterEach(async () => {
    const scheduler = await import('./checkinScheduler.js');
    scheduler.__resetCheckinSchedulerForTests();
    vi.useRealTimers();
  });

  it('switches from cron mode to interval mode and back', async () => {
    const setIntervalSpy = vi.spyOn(globalThis, 'setInterval');
    const clearIntervalSpy = vi.spyOn(globalThis, 'clearInterval');
    const scheduler = await import('./checkinScheduler.js');

    scheduler.updateCheckinSchedule({
      mode: 'cron',
      cronExpr: '0 8 * * *',
      intervalHours: 6,
    });
    expect(scheduleMock).toHaveBeenCalledTimes(1);

    scheduler.updateCheckinSchedule({
      mode: 'interval',
      intervalHours: 6,
    });
    expect(cronStopMock).toHaveBeenCalledTimes(1);
    expect(setIntervalSpy).toHaveBeenCalledTimes(1);

    scheduler.updateCheckinSchedule({
      mode: 'cron',
      cronExpr: '5 9 * * *',
      intervalHours: 6,
    });
    expect(clearIntervalSpy).toHaveBeenCalledTimes(1);
    expect(scheduleMock).toHaveBeenCalledTimes(2);
  });

  it('checks for a reminder only after the scheduled cron account checks finish', async () => {
    const scheduler = await import('./checkinScheduler.js');
    let complete!: (value: unknown[]) => void;
    allMock.mockReturnValue(new Promise<unknown[]>((resolve) => { complete = resolve; }));
    scheduler.updateCheckinSchedule({ mode: 'cron', cronExpr: '0 8 * * *' });
    const [, runCron] = scheduleMock.mock.calls[0];
    const done = runCron();
    expect(allMock).toHaveBeenCalledWith({ scheduleMode: 'cron' });
    expect(reminderMock).not.toHaveBeenCalled();
    complete([]);
    await done;
    expect(reminderMock).toHaveBeenCalledTimes(1);
  });

  it('checks for a reminder after a completed interval pass, not on each empty poll', async () => {
    const scheduler = await import('./checkinScheduler.js');
    rowsMock.mockReturnValue([{ accounts: { id: 1, checkinEnabled: true, status: 'active' }, sites: { status: 'active' } }]);
    allMock.mockResolvedValue([{ accountId: 1, result: { success: true, skipped: true } }]);
    scheduler.updateCheckinSchedule({ mode: 'interval', intervalHours: 6 });
    await vi.advanceTimersByTimeAsync(120_000);
    expect(allMock).toHaveBeenCalledTimes(1);
    expect(allMock).toHaveBeenCalledWith({ scheduleMode: 'interval', accountIds: [1] });
    expect(reminderMock).toHaveBeenCalledTimes(1);
  });

  it('间隔签到在读取账号失败后仍执行下一次轮询', async () => {
    const scheduler = await import('./checkinScheduler.js');
    const warning = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      rowsMock.mockRejectedValueOnce(new Error('private query'));
      scheduler.updateCheckinSchedule({ mode: 'interval', intervalHours: 6 });
      await vi.advanceTimersByTimeAsync(120_000);
      expect(rowsMock).toHaveBeenCalledTimes(2);
      expect(warning).toHaveBeenCalledTimes(1);
      expect(warning).toHaveBeenCalledWith(expect.stringContaining('IntervalCheckin'));
    } finally {
      warning.mockRestore();
    }
  });

  it('selects due accounts from the last successful checkin time', async () => {
    const scheduler = await import('./checkinScheduler.js');
    const now = new Date('2026-03-20T12:00:00.000Z');

    expect(scheduler.selectDueIntervalCheckinAccountIds([
      { id: 1, lastCheckinAt: null },
      { id: 2, lastCheckinAt: '2026-03-20T05:59:59.000Z' },
      { id: 3, lastCheckinAt: '2026-03-20T06:30:00.000Z' },
    ], 6, now)).toEqual([1, 2]);
  });
  it('stops automatic cron and interval triggers when globally disabled and recreates only one schedule', async () => {
    const scheduler = await import('./checkinScheduler.js');
    const { config } = await import('../config.js');
    scheduler.updateCheckinSchedule({ mode: 'cron', cronExpr: '0 8 * * *' });
    const staleCronCallback = scheduleMock.mock.calls[0][1];
    config.checkinEnabled = false;
    scheduler.updateCheckinSchedule({ mode: 'interval', intervalHours: 6 });
    await staleCronCallback(); await vi.advanceTimersByTimeAsync(120_000);
    expect(allMock).not.toHaveBeenCalled(); expect(cronStopMock).toHaveBeenCalledTimes(1);
    config.checkinEnabled = true;
    scheduler.updateCheckinSchedule({ mode: 'cron', cronExpr: '0 8 * * *' });
    expect(scheduleMock).toHaveBeenCalledTimes(2);
  });

});
