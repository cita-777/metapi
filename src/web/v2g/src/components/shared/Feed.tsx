import { useEffect, useRef, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useI18n } from '../../../../i18n';
import { formatDayLabel, formatTimeLocal } from '../../../../domain/displayFormat';
import { useAddressQuery, usePaging } from './address';
import { useSearchable } from './useSearchable';
import { CollectionToolbar, LedgerSkeleton, Paper, type CollectionViews } from './Ledger';
import { EmptyMessage, type ListStatus } from './ManagementUi';
import { OpenMark } from './OpenMark';
import { PaginationBar } from './PaginationBar';
import { RowTiming } from './RowTime';

const PAGE_SIZES = [25, 50, 100];

/** 服务器分页记录的搜索词和页码，都在地址里。换搜索词、筛选条件或每页数量时回到第一页。 */
export function useFeedState({ pageSize = 50 } = {}) {
  const { text, setText, q } = useAddressQuery();
  const { page, size, setPage, setSize } = usePaging(PAGE_SIZES, pageSize);
  return {
    query: text,
    /** 用于请求的搜索词，停下输入后才跟上。 */
    q,
    page,
    limit: size,
    offset: (page - 1) * size,
    setPage,
    setQuery: setText,
    setPageSize: setSize,
  };
}

function groupByDay<T>(rows: readonly T[], labelOf: (row: T) => string): { label: string; rows: readonly T[] }[] {
  const groups: { label: string; rows: T[] }[] = [];
  for (const row of rows) {
    const label = labelOf(row);
    const last = groups.at(-1);
    if (last?.label === label) last.rows.push(row);
    else groups.push({ label, rows: [row] });
  }
  return groups;
}

/** 服务器分页的记录：最新的在前，按天分组。 */
export function Feed<T extends { id: number }, V extends string = string>({
  label,
  feed,
  rows,
  total,
  status,
  dateOf,
  children,
  views,
  filters,
  narrowed,
  onClear,
  empty,
  selectedId,
  aside,
  className,
}: {
  label: string;
  feed: ReturnType<typeof useFeedState>;
  rows: readonly T[] | undefined;
  total: number | undefined;
  status: ListStatus;
  /** 按哪个时间分组。不传就不分组。 */
  dateOf?: (row: T) => string | null;
  children: (row: T) => ReactNode;
  views?: CollectionViews<V>;
  filters?: ReactNode;
  /** 搜索之外的筛选条件是否生效，以及如何清除。 */
  narrowed: boolean;
  onClear: () => void;
  /** 还没有任何记录时的说明和下一步。 */
  empty: ReactNode;
  /** 正在旁边看的一条。 */
  selectedId?: number | null;
  /** 写在日期那一行里，跟着日期一起吸顶，例如时间刻度、当天的合计。whole：这一天的记录都在这一页。 */
  aside?: ReactNode | ((rows: readonly T[], whole: boolean) => ReactNode);
  className?: string;
}) {
  const { language } = useI18n();
  const top = useRef<HTMLDivElement>(null);
  const lastPage = Math.max(1, Math.ceil((total ?? 0) / feed.limit));
  // 换条件时仍显示上一次的结果。日期是否完整也要按这一批记录的分页判断。
  const last = useRef<{ rows: readonly T[]; total: number; page: number; pages: number }>(undefined);
  if (rows && total !== undefined) last.current = { rows, total, page: feed.page, pages: lastPage };
  // 记录变少后，原来那一页可能已经不存在。
  const beyond = status === 'ready' && rows !== undefined && total !== undefined && feed.page > lastPage;
  const { setPage } = feed;
  useEffect(() => {
    if (beyond) setPage(lastPage);
  }, [beyond, lastPage, setPage]);
  const shown = status === 'error' ? undefined : last.current;
  const filtered = narrowed || feed.query !== '';
  const searchable = useSearchable(total, filtered);
  if (status === 'error' && !filtered) return null;
  if (status === 'ready' && total === 0 && !filtered) return <div className="cb-pane">{empty}</div>;
  const pages = Math.max(1, Math.ceil((shown?.total ?? 0) / feed.limit));
  const all = shown?.rows ?? [];
  const byDay = dateOf ? groupByDay(all, (row) => formatDayLabel(dateOf(row), language)) : [];
  // 大多数日子只有一条时，一条就要占一行日期，不如把日期写进每一行。日期那行写着刻度时，还是要留着。
  const dated = !!dateOf && typeof aside !== 'object' && all.length > 3 && byDay.length > all.length * 0.6;
  const groups = !dateOf || dated ? [{ label: '', rows: all }] : byDay;
  const whole = (order: number) =>
    !!shown && (order > 0 || shown.page === 1) && (order < groups.length - 1 || shown.page >= shown.pages);
  const timeOf = (row: T | undefined) => (row && dateOf ? formatTimeLocal(dateOf(row)) : '');
  return (
    <div ref={top} className={cn('min-w-0 scroll-mt-(--shell-top)', className)}>
      <Paper
        toolbar={
          (searchable || filters) && (
            <CollectionToolbar
              label={label}
              query={feed.query}
              onQueryChange={feed.setQuery}
              searchable={searchable}
              views={views}
              filters={searchable && filters}
            />
          )
        }
        footer={
          <PaginationBar
            className="px-3 pt-3 pb-2"
            page={feed.page}
            pageCount={pages}
            total={shown?.total ?? 0}
            pageSize={feed.limit}
            pageSizeOptions={PAGE_SIZES}
            onPageChange={(page) => {
              feed.setPage(page);
              top.current?.scrollIntoView?.({ block: 'start' });
            }}
            onPageSizeChange={feed.setPageSize}
          />
        }
      >
        {!shown && status === 'loading' && <LedgerSkeleton />}
        {shown?.rows.length === 0 && (
          <EmptyMessage
            action={
              filtered && (
                <Button
                  size="sm"
                  variant="secondary"
                  onClick={() => {
                    feed.setQuery('');
                    onClear();
                  }}
                >
                  清除筛选
                </Button>
              )
            }
          />
        )}
        <div className={cn('transition-opacity duration-150', status === 'loading' && shown && 'opacity-50')}>
          {groups.map((group, order) =>
            group.rows.length === 0 ? null : (
              <section key={group.label} aria-label={group.label || label}>
                {group.label && (
                  <h2 className="cb-day cb-faint text-xs font-semibold">
                    <span className="inline-block first-letter:uppercase">{group.label}</span>
                    {typeof aside === 'function' ? aside(group.rows, whole(order)) : aside}
                  </h2>
                )}
                <ul data-dated={dated || undefined}>
                  {group.rows.map((row, index) => (
                    <li key={row.id} className="cb-line min-w-0">
                      {row.id === selectedId && <OpenMark />}
                      <RowTiming value={{ dated, ditto: !dated && index > 0 && timeOf(row) === timeOf(group.rows[index - 1]) }}>
                        {children(row)}
                      </RowTiming>
                    </li>
                  ))}
                </ul>
              </section>
            ),
          )}
        </div>
      </Paper>
    </div>
  );
}
