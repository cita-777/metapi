import { afterEach, describe, expect, it, vi } from 'vitest';
import { __resetSiteCheckinSchedulerForTests, __shouldAttemptTodayForTests, executeSiteCheckinSchedulePass } from './siteCheckinScheduler.js';
import { createCheckinPreset } from '../shared/siteCheckin.js';
const allMock = vi.hoisted(() => vi.fn());
const checkinAllMock = vi.hoisted(() => vi.fn());
const uncertainMock = vi.hoisted(() => vi.fn().mockResolvedValue(false));
vi.mock('../db/index.js', () => {
  const chain = { where: () => chain, from: () => chain, innerJoin: () => chain, all: (...args: unknown[]) => allMock(...args) };
  return { db: { select: () => chain }, schema: { accounts: { checkinEnabled: 'checkinEnabled', status: 'status', siteId: 'siteId', lastCheckinAt: 'lastCheckinAt' }, sites: { id: 'id', status: 'status', checkinConfig: 'checkinConfig' } } };
});
vi.mock('./checkinService.js', () => ({ checkinAll: (...args: unknown[]) => checkinAllMock(...args), buildCheckinSummaryMessage: () => 'ok' }));
vi.mock('./notifyService.js', () => ({ sendNotification: vi.fn() }));
vi.mock('./customCheckinPersistenceService.js', () => ({ hasUncertainDailyClaimToday: (...args: unknown[]) => uncertainMock(...args) }));
afterEach(() => { __resetSiteCheckinSchedulerForTests(); allMock.mockReset(); checkinAllMock.mockReset(); uncertainMock.mockReset().mockResolvedValue(false); });
describe('site-specific check-in schedule', () => {
  const config = createCheckinPreset('claim');
  it('honors configured time zone and at-most-once daily timestamps', () => {
    expect(__shouldAttemptTodayForTests(config, null, new Date('2026-12-16T15:58:00Z'))).toBe(false);
    expect(__shouldAttemptTodayForTests(config, null, new Date('2026-12-16T15:59:00Z'))).toBe(true);
    expect(__shouldAttemptTodayForTests(config, '2026-12-16T15:59:01Z', new Date('2026-12-16T16:00:00Z'))).toBe(false);
    expect(__shouldAttemptTodayForTests(config, '2026-12-15T15:59:00Z', new Date('2026-12-17T15:59:00Z'))).toBe(true);
  });
  it('keeps check-in enabled for routing-disabled accounts and skips account opt-outs and disabled sites', async () => {
    allMock.mockResolvedValue([
      { accounts: { id: 1, checkinEnabled: true, status: 'active', lastCheckinAt: null }, sites: { status: 'active', checkinConfig: JSON.stringify(config) } },
      { accounts: { id: 2, checkinEnabled: false, status: 'active', lastCheckinAt: null }, sites: { status: 'active', checkinConfig: JSON.stringify(config) } },
      { accounts: { id: 3, checkinEnabled: true, status: 'active', lastCheckinAt: null }, sites: { status: 'active', checkinConfig: JSON.stringify({ version: 1, mode: 'native' }) } },
      { accounts: { id: 4, checkinEnabled: true, status: 'disabled', lastCheckinAt: null }, sites: { status: 'active', checkinConfig: JSON.stringify(config) } },
      { accounts: { id: 5, checkinEnabled: true, status: 'active', lastCheckinAt: null }, sites: { status: 'disabled', checkinConfig: JSON.stringify(config) } },
    ]);
    checkinAllMock.mockResolvedValue([]);
    const result = await executeSiteCheckinSchedulePass(new Date('2026-12-16T15:59:00Z'));
    expect(result).toEqual({ due: 2, checked: 0 });
    expect(checkinAllMock).toHaveBeenCalledWith({ accountIds: [1, 4], scheduleMode: 'cron', source: 'scheduled' });
  });
  it('skips a scheduled daily account after an uncertain claim without notifying a retry', async () => {
    uncertainMock.mockResolvedValueOnce(true);
    allMock.mockResolvedValueOnce([{ accounts: { id: 7, checkinEnabled: true, status: 'active', lastCheckinAt: null }, sites: { status: 'active', checkinConfig: JSON.stringify(config) } }]);
    const result = await executeSiteCheckinSchedulePass(new Date('2026-12-16T15:59:00Z'));
    expect(result).toEqual({ due: 0, checked: 0 });
    expect(checkinAllMock).not.toHaveBeenCalled();
  });
  it('does not hit the shared scheduler for preset sites without a custom daily schedule', async () => {
    allMock.mockResolvedValue([{ accounts: { id: 9, checkinEnabled: true, status: 'active', lastCheckinAt: null }, sites: { status: 'active', checkinConfig: JSON.stringify({ version: 1, mode: 'native' }) } }]);
    expect(await executeSiteCheckinSchedulePass()).toEqual({ due: 0, checked: 0 });
    expect(checkinAllMock).not.toHaveBeenCalled();
  });
});
