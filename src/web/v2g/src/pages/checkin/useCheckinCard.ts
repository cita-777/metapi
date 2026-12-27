import { useMemo } from 'react';
import { useDomainResource } from '@/app/domainResources';
import type { ApiRequestOptions } from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import type { ManagementAccount } from '../management/resourceQueries';
import { api } from '../operations/useOperations';
import { punchCard, type Punch } from './checkinPresentation';

/** 打卡表往回看几天，包括今天。 */
const CARD_DAYS = 30;
/** 今天和以前各读多少条为止。连接很多时，看得到的天数就少一些。 */
const MAX_RECORDS = 500;
const PAGE = 100;

/** 某一天往前数几天的零点。按日历算，夏令时切换的那天也对。 */
function midnight(from: number, daysAgo = 0): number {
  const date = new Date(from);
  date.setHours(0, 0, 0, 0);
  date.setDate(date.getDate() - daysAgo);
  return date.getTime();
}

interface Records {
  /** 从新到旧。 */
  items: CheckinItem[];
  /** 这段时间的都读到了。 */
  whole: boolean;
}

/** 只要仍有关联的记录。第一页告诉有多少，其余的同时读。 */
async function readRecords(from: number, to: number | undefined, options: ApiRequestOptions): Promise<Records> {
  const read = (offset: number) =>
    api.getCheckinQuery(
      {
        from: new Date(from).toISOString(),
        to: to === undefined ? undefined : new Date(to).toISOString(),
        limit: PAGE,
        offset,
        includeDetached: false,
      },
      options,
    );
  const first = await read(0);
  const wanted = Math.min(first.total, MAX_RECORDS);
  const rest = await Promise.all(
    Array.from({ length: Math.max(0, Math.ceil(wanted / PAGE) - 1) }, (_, index) => read((index + 1) * PAGE)),
  );
  const items = [first, ...rest].flatMap((page) => page.items);
  return { items, whole: items.length >= first.total };
}

/** 没有全部读到时，最早的一天可能只有一部分，从下一天算起。 */
function firstWholeDay({ items, whole }: Records, today: number): number {
  const earliest = midnight(today, CARD_DAYS - 1);
  if (whole) return earliest;
  const oldest = parseServerUtcDateTime(items.at(-1)?.createdAt)?.getTime();
  return oldest === undefined ? today : Math.max(earliest, midnight(oldest, -1));
}

export interface CheckinCard {
  /** 每一天的零点，从旧到新，最后一个是今天。 */
  days: number[];
  /** 这些天的签到记录，从新到旧。还没有读到时为空，先画一张空表。 */
  records?: CheckinItem[];
  /** 今天读取失败且没有可用的记录，不能据此判断是否已签到。 */
  todayUnavailable: boolean;
  /** 一行一个连接，一格一天。连接没有读到时为空。 */
  rows: Punch[][];
}

/** 最近一个月的打卡表：今天的随时更新，以前的不会再变，只读一次。 */
export function useCheckinCard(accounts: readonly ManagementAccount[] | undefined): CheckinCard {
  const today = midnight(Date.now());
  const now = useDomainResource(['checkin'], (signal) => readRecords(today, undefined, { signal }), { resourceKey: String(today) });
  const past = useDomainResource([], (signal) => readRecords(midnight(today, CARD_DAYS - 1), today, { signal }), {
    resourceKey: String(today),
  });
  const card = useMemo(() => {
    // 两段查询都结束后，保留各自读到的记录。历史不可用时只列今天。
    const ready = (now.data || now.error) && (past.data || past.error);
    const first = past.data ? firstWholeDay(past.data, today) : past.error ? today : midnight(today, CARD_DAYS - 1);
    const days: number[] = [];
    for (let ago = CARD_DAYS - 1; ago >= 0; ago -= 1) {
      const day = midnight(today, ago);
      if (day >= first) days.push(day);
    }
    const records = ready ? [...(now.data?.items ?? []), ...(past.data?.items ?? [])] : undefined;
    return { days, records, todayUnavailable: !now.data && !!now.error };
  }, [now.data, now.error, past.data, past.error, today]);
  const rows = useMemo(() => punchCard(accounts ?? [], card.records ?? [], card.days, card.todayUnavailable), [accounts, card]);
  return { ...card, rows };
}
