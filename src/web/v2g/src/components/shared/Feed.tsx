import { useDeferredValue, useEffect, useRef, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useI18n } from '../../../../i18n';
import { formatDayLabel } from '../../../../domain/displayFormat';
import { useSearchable } from './useSearchable';
import { CollectionToolbar, LedgerSkeleton, Paper, type CollectionViews } from './Ledger';
import { EmptyMessage, type ListStatus } from './ManagementUi';
import { PaginationBar } from './PaginationBar';

/** 服务器分页记录的搜索词和页码。换搜索词、筛选条件或每页数量时回到第一页。 */
export function useFeedState({ query: initialQuery = '', pageSize: initialSize = 50 } = {}) {
  const [query, setQuery] = useState(initialQuery);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(initialSize);
  const q = useDeferredValue(query);
  return {
    query,
    /** 用于请求的搜索词，输入时稍后才跟上。 */
    q,
    page,
    limit: pageSize,
    offset: (page - 1) * pageSize,
    setPage,
    setQuery: (value: string) => {
      setQuery(value);
      setPage(1);
    },
    setPageSize: (value: number) => {
      setPageSize(value);
      setPage(1);
    },
    /** 包装筛选条件的 setter。 */
    filter:
      <T,>(set: (value: T) => void) =>
      (value: T) => {
        set(value);
        setPage(1);
      },
  };
}

function groupByDay<T>(rows: readonly T[], labelOf: (row: T) => string): { label: string; rows: T[] }[] {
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
  twoColumns = false,
  pageSizes = [25, 50, 100],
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
  /** 正在旁边阅读的一条。 */
  selectedId?: number | null;
  /** 每行内容不多时，宽屏分成两列。 */
  twoColumns?: boolean;
  pageSizes?: number[];
  className?: string;
}) {
  const { language } = useI18n();
  const top = useRef<HTMLDivElement>(null);
  // 换条件时数据会先清空，期间继续显示上一次的结果并变淡，页面不会跳。
  const last = useRef<{ rows: readonly T[]; total: number }>(undefined);
  if (rows && total !== undefined) last.current = { rows, total };
  // 记录变少后，原来那一页可能已经不存在。
  const lastPage = Math.max(1, Math.ceil((total ?? 0) / feed.limit));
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
  const groups = dateOf
    ? groupByDay(shown?.rows ?? [], (row) => formatDayLabel(dateOf(row), language))
    : [{ label: '', rows: [...(shown?.rows ?? [])] }];
  return (
    <div ref={top} className={cn('min-w-0 scroll-mt-24', className)}>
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
            pageCount={Math.max(1, Math.ceil((shown?.total ?? 0) / feed.limit))}
            total={shown?.total ?? 0}
            pageSize={feed.limit}
            pageSizeOptions={pageSizes}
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
          {groups.map((group) =>
            group.rows.length === 0 ? null : (
              <section key={group.label} aria-label={group.label || label}>
                {group.label && (
                  <h2 className="cb-faint px-3 pt-4 pb-1.5 text-xs font-semibold">{group.label}</h2>
                )}
                <ul className={cn(twoColumns && '@5xl/paper:grid @5xl/paper:grid-cols-2 @5xl/paper:gap-x-5')}>
                  {group.rows.map((row) => (
                    <li key={row.id} data-selected={row.id === selectedId || undefined} className="cb-line min-w-0">
                      {children(row)}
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
