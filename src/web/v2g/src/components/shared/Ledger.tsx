import { useMemo, useRef, useState, type ReactNode } from 'react';
import { ListChecks, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Checkbox, SearchField } from '@/components/ui/controls';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';
import { useI18n } from '../../../../i18n';
import { useAddressQuery, usePaging } from './address';
import { useSearchable } from './useSearchable';
import { InkDock } from './InkDock';
import { OpenMark } from './OpenMark';
import { EmptyMessage, type ListStatus } from './ManagementUi';
import { PaginationBar } from './PaginationBar';
import { RowFailure, type Failure } from './RowFailure';
import { RowMenu, type RowAction } from './RowMenu';

/** 右侧的一栏。宽度写在 className 里，各行才能对齐。 */
export interface LedgerCell {
  id: string;
  content: ReactNode;
  className?: string;
}

/** 一行由固定的几个位置组成，各页面只填内容。 */
export interface LedgerLine {
  /** 纯文本名称，用于读屏和菜单。 */
  name: string;
  avatar?: ReactNode;
  title?: ReactNode;
  subtitle?: ReactNode;
  /** 名称右边的一大块，占满到右侧各栏之前的宽度，例如路由的分流。列表窄时不显示。 */
  body?: ReactNode;
  cells?: (LedgerCell | false | undefined)[];
  /** 最右侧的数值。 */
  value?: ReactNode;
  /** 开关这类始终可见的控件。 */
  control?: ReactNode;
  menu?: (RowAction | false | undefined)[];
  /** 停用的行变淡。 */
  dim?: boolean;
  /** 刚才没做成的事，写在副标题的位置。 */
  failure?: Failure;
  /** 整行可点。 */
  onOpen?: () => void;
}

export interface CollectionViews<V extends string = string> {
  label: string;
  value: V;
  onChange: (value: V) => void;
  /** 数量为 0 的分段不显示；只剩一个分段时整个控件不显示。服务器分页的列表不知道各段数量，不传。 */
  items: { id: V; label: string; count?: number }[];
}

/** 列表顶部：左侧是分段和筛选，右侧是搜索和其他按钮。放不下时分段独占一行，其余并排。 */
export function CollectionToolbar<V extends string>({
  label,
  query,
  onQueryChange,
  searchable,
  views,
  filters,
  actions,
}: {
  /** 搜索的对象，例如“连接”。 */
  label: string;
  query: string;
  onQueryChange: (value: string) => void;
  /** 只有几条记录时一眼能看完，不显示搜索和分段。 */
  searchable: boolean;
  views?: CollectionViews<V>;
  filters?: ReactNode;
  actions?: ReactNode;
}) {
  const { t } = useI18n();
  const segments = views?.items.filter((item, index) => index === 0 || item.count !== 0 || item.id === views.value) ?? [];
  const search = t(`搜索${label}`);
  return (
    <>
      <div className="flex min-w-0 flex-wrap items-center gap-2 @max-3xl:contents">
        {views && searchable && segments.length > 1 && (
          <div className="min-w-0 @max-3xl:w-full @max-3xl:overflow-x-auto @max-3xl:rounded-full [scrollbar-width:none]">
            <CorbelSegmented
              fit
              label={views.label}
              value={views.value}
              onChange={views.onChange}
              items={segments}
              counts={Object.fromEntries(segments.map((item) => [item.id, item.count])) as Partial<Record<V, number>>}
              className="@max-3xl:w-max @max-3xl:min-w-full"
            />
          </div>
        )}
        {filters}
      </div>
      <div className="ml-auto flex items-center gap-2 @max-3xl:min-w-40 @max-3xl:flex-1">
        {searchable && (
          <SearchField
            aria-label={search}
            placeholder={search}
            value={query}
            onValueChange={onQueryChange}
            className="w-40 @max-3xl:w-auto @max-3xl:flex-1 @4xl:w-60 [&_input]:h-9 [&_input]:text-control"
          />
        )}
        {actions}
      </div>
    </>
  );
}

interface CollectionProps<T extends { id: string }, V extends string> {
  rows: T[];
  label: string;
  /** 需要搜索卡片上看不到的字段时，少量记录也显示搜索框。 */
  alwaysShowSearch?: boolean;
  /** 数据到位前不显示“没有记录”；读取失败的原因由页面上方的 ResourceFeedback 给出。 */
  status?: ListStatus;
  views?: CollectionViews<V>;
  filters?: ReactNode;
  /** drop 把做完的从选中的里去掉，没做成的继续选着；一条不剩时退出批量选择。 */
  batch?: (ids: string[], drop: (ids: readonly string[]) => void) => ReactNode;
  /** 卡片里还能单独选的下一级记录，例如站点里的连接。ID 不能和行的 ID 相同。 */
  itemIds?: (row: T) => readonly string[];
  /** 有的卡片只允许选择里面的记录，不允许整张卡片操作。 */
  canPickRow?: (row: T) => boolean;
  /** 还没有任何数据时的说明和下一步，与“筛选无结果”分开。 */
  empty?: ReactNode;
  /** 调用方自己的筛选是否生效，以及如何一并清除。 */
  hasFilters?: boolean;
  onClearFilters?: () => void;
}

/** 没有在批量选择。 */
const NOTHING = { selection: [], picking: false };

type CollectionSearch<T> = ReturnType<typeof useAddressQuery> & { matches?: (row: T) => boolean };

function useTextSearch<T>(searchText: (row: T) => string): CollectionSearch<T> {
  const search = useAddressQuery();
  const query = search.needle.trim().toLowerCase();
  const matches = useMemo(() => query ? (row: T) => searchText(row).toLowerCase().includes(query) : undefined, [query, searchText]);
  return { ...search, matches };
}

/** 列表和卡片墙共用的搜索、分段、批量选择和翻页。搜索词和页码在地址里，后退回来还在原处。 */
function useCollection<T extends { id: string }, V extends string>(
  {
    rows,
    label,
    alwaysShowSearch = false,
    status = 'ready',
    views,
    filters,
    batch,
    itemIds,
    canPickRow,
    empty,
    hasFilters = false,
    onClearFilters,
  }: CollectionProps<T, V>,
  pageSizes: number[],
  search: CollectionSearch<T>,
) {
  const top = useRef<HTMLDivElement>(null);
  const pick = useRef<HTMLButtonElement>(null);
  const { page, size, setPage, setSize } = usePaging(pageSizes);
  const query = search.needle.trim().toLowerCase();
  const [{ selection, picking }, setPicked] = useState<{ selection: readonly string[]; picking: boolean }>(NOTHING);
  const { matches } = search;
  const filtered = useMemo(() => matches ? rows.filter(matches) : rows, [rows, matches]);
  const pageCount = Math.max(1, Math.ceil(filtered.length / size));
  // 正在输入的搜索词还没写进地址，页码也还没回到第一页。
  const current = search.ahead ? 1 : Math.min(page, pageCount);
  const visible = filtered.slice((current - 1) * size, current * size);
  // 搜索和翻页只改变展示。页面筛选从 rows 移除的记录要同时取消选择。
  const selectable = new Set<string>();
  const covered = new Set<string>();
  if (selection.length > 0)
    for (const row of rows) {
      const whole = canPickRow?.(row) !== false;
      if (whole) selectable.add(row.id);
      if (!itemIds) continue;
      // 整行选中后，里面的记录保留选择，但不再单独计数。
      const picked = whole && selection.includes(row.id);
      for (const id of itemIds(row)) {
        selectable.add(id);
        if (picked) covered.add(id);
      }
    }
  const visibleIds = visible.flatMap((row) => canPickRow?.(row) === false ? itemIds?.(row) ?? [] : [row.id]);
  const retained = selection.filter((id) => selectable.has(id));
  if (status === 'ready' && retained.length !== selection.length) setPicked({ selection: retained, picking });
  const ids = covered.size ? retained.filter((id) => !covered.has(id)) : retained;
  const narrowed = search.text !== '' || hasFilters;
  const searchable = useSearchable(status === 'ready' ? rows.length : undefined, narrowed);
  const blank = rows.length === 0 && status === 'ready' && !narrowed ? empty : undefined;
  const setSelection = (change: (selection: readonly string[]) => readonly string[]) =>
    setPicked((prev) => ({ ...prev, selection: change(prev.selection) }));
  const drop = (done: readonly string[]) => {
    const completed = new Set(done);
    if (itemIds) {
      for (const row of rows) {
        if (completed.has(row.id)) for (const id of itemIds(row)) completed.add(id);
      }
    }
    setPicked((prev) => {
      const rest = prev.selection.filter((id) => !completed.has(id));
      return { selection: rest, picking: prev.picking && rest.length > 0 };
    });
  };

  const pickButton = (compact: boolean) => batch && visibleIds.length > 1 && (
    <Button
      ref={pick}
      size={compact ? 'icon-sm' : 'xs'}
      variant={picking ? 'default' : 'ghost'}
      title={compact ? '批量选择' : undefined}
      aria-label="批量选择"
      aria-pressed={picking}
      onClick={() => setPicked(picking ? NOTHING : { selection, picking: true })}
      className={compact || picking ? undefined : 'text-[var(--cb-muted)]'}
    >
      <ListChecks />
      {!compact && '批量选择'}
    </Button>
  );
  const toolbar = (alwaysShowSearch || searchable || filters) && (
    <CollectionToolbar
      label={label}
      query={search.text}
      onQueryChange={search.setText}
      searchable={alwaysShowSearch || searchable}
      views={searchable ? views : undefined}
      filters={filters}
      actions={pickButton(true)}
    />
  );

  return {
    top,
    toolbar,
    filtered,
    visible,
    query,
    blank: alwaysShowSearch ? undefined : blank,
    failed: rows.length === 0 && status === 'error',
    loading: rows.length === 0 && status === 'loading',
    picking: picking || ids.length > 0,
    isPicked: (id: string) => ids.includes(id),
    picker: (id: string, name: string) =>
      batch && (
        <Checkbox
          aria-label={`选择 ${name}`}
          checked={ids.includes(id)}
          onCheckedChange={() =>
            setSelection((prev) =>
              prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
            )
          }
          className="grid size-10 place-items-center rounded-full border-0 bg-transparent! before:size-5.5 before:rounded-full before:border-[1.5px] before:border-[var(--cb-faint)] before:content-[''] after:inset-0 data-checked:before:hidden [&_[data-slot=checkbox-indicator]]:size-5.5 [&_[data-slot=checkbox-indicator]]:rounded-full [&_[data-slot=checkbox-indicator]]:bg-primary"
        />
      ),
    nothing: blank ?? (
      <EmptyMessage
        action={
          narrowed && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => {
                search.setText('');
                onClearFilters?.();
              }}
            >
              清除筛选
            </Button>
          )
        }
      />
    ),
    footer: !toolbar && batch && visibleIds.length > 1 ? (
      <div className="flex justify-end px-1 pt-1.5">{pickButton(false)}</div>
    ) : (
      <PaginationBar
        className="px-3 pt-3 pb-2"
        page={current}
        pageCount={pageCount}
        total={filtered.length}
        pageSize={size}
        pageSizeOptions={pageSizes}
        onPageChange={(next) => {
          setPage(next);
          top.current?.scrollIntoView?.({ block: 'start' });
        }}
        onPageSizeChange={setSize}
      />
    ),
    batchBar: batch && ids.length > 0 && (
      <InkDock
        label="批量操作"
        returnTo={pick}
        start={`已选 ${ids.length}`}
        end={
          <Button
            size="icon-xs"
            variant="ghost"
            aria-label="取消选择"
            onClick={() => setPicked(NOTHING)}
            className="shrink-0"
          >
            <X />
          </Button>
        }
      >
        {!visibleIds.every((id) => ids.includes(id)) && (
          <Button
            size="xs"
            variant="ghost"
            onClick={() => setSelection((prev) => [...new Set([...prev, ...visibleIds])])}
          >
            全选本页
          </Button>
        )}
        {batch(ids, drop)}
      </InkDock>
    ),
  };
}

const TOOLBAR = 'flex flex-wrap items-center justify-between gap-x-3 gap-y-2';

/** 一整块纸面，顶部是工具栏，底部是翻页。 */
export function Paper({
  toolbar,
  footer,
  children,
  className,
}: {
  toolbar?: ReactNode;
  footer?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn('cb-pane @container/paper p-2', className)}>
      {toolbar && <div className={cn(TOOLBAR, 'px-3 pt-2.5 pb-3')}>{toolbar}</div>}
      {children}
      {footer}
    </div>
  );
}

/** 图标位。批量选择时，选择框和图标占同一个位置。 */
export function PickSlot({
  picker,
  picking,
  dim,
  children,
}: {
  picker?: ReactNode;
  picking?: boolean;
  dim?: boolean;
  children?: ReactNode;
}) {
  return (
    <span
      data-picking={(picker && picking) || undefined}
      className="cb-pick relative inline-grid size-8 shrink-0 place-items-center"
    >
      <span data-dim={Boolean(dim)} className="cb-pick-face inline-flex">
        {children}
      </span>
      {picker && <span className="cb-pick-box absolute -inset-1 z-[1] grid">{picker}</span>}
    </span>
  );
}

export function LedgerRow({
  line,
  picker,
  picking,
  record = '',
  open = false,
}: {
  line: LedgerLine;
  picker?: ReactNode;
  picking?: boolean;
  /** 同一个列表里的记录写一样的值，上下键在它们之间走。 */
  record?: string;
  /** 详情正开着。 */
  open?: boolean;
}) {
  const cells = (line.cells ?? []).filter((cell) => cell !== false && cell !== undefined);
  const menu = (line.menu ?? []).filter((item) => item !== false && item !== undefined);
  const dim = Boolean(line.dim);
  const heading = (
    <>
      <span data-dim={dim} className="flex min-w-0 items-center gap-2 text-sm font-semibold">
        {line.title ?? (
          <span translate="no" title={line.name} className="truncate">
            {line.name}
          </span>
        )}
      </span>
      {line.subtitle && !line.failure && (
        <span data-dim={dim} className="cb-faint mt-0.5 block min-w-0 truncate text-xs leading-relaxed">{line.subtitle}</span>
      )}
    </>
  );
  return (
    <div className="flex min-h-16 items-center gap-3.5 px-3 py-2.5 max-sm:gap-3">
      {open && <OpenMark />}
      <PickSlot picker={picker} picking={picking} dim={line.dim}>
        {line.avatar}
      </PickSlot>
      <div className="min-w-0 flex-1">
        {line.onOpen ? (
          <button
            type="button"
            data-line-main
            data-record={record}
            aria-current={open || undefined}
            onClick={line.onOpen}
            className={cn('w-full', line.body ? 'flex items-start gap-6' : 'block')}
          >
            {line.body ? (
              <>
                <span className="block min-w-0 flex-1 @xl/paper:w-[32%] @xl/paper:max-w-64 @xl/paper:flex-none @6xl/paper:max-w-80">{heading}</span>
                <span data-dim={dim} className="hidden min-w-0 flex-1 @xl/paper:block">
                  {!line.failure && line.body}
                </span>
              </>
            ) : (
              heading
            )}
          </button>
        ) : (
          heading
        )}
        {line.failure && <RowFailure failure={line.failure} className="mt-0.5 leading-relaxed" />}
      </div>
      {cells.map((cell) => (
        <div
          key={cell.id}
          data-dim={dim}
          className={cn('cb-muted shrink-0 text-control', cell.className)}
        >
          {cell.content}
        </div>
      ))}
      {line.value !== undefined && (
        <div data-dim={dim} className="shrink-0 text-right text-[0.9375rem] font-semibold tabular-nums">
          {line.value}
        </div>
      )}
      {(line.control || menu.length > 0) && (
        <div className="flex shrink-0 items-center gap-1.5">
          {line.control}
          {menu.length > 0 && (
            <span className="cb-reveal inline-flex">
              <RowMenu name={line.name} items={menu} />
            </span>
          )}
        </div>
      )}
    </div>
  );
}

/** 数据到位前的占位行，形状和真实的行一致。 */
export function LedgerSkeleton({ rows = 6 }: { rows?: number }) {
  return (
    <div role="status">
      <span className="sr-only">正在读取…</span>
      {Array.from({ length: rows }, (_, index) => (
        <div key={index} aria-hidden="true" className="flex min-h-16 items-center gap-3.5 px-3">
          <span className="cb-skeleton size-8 rounded-full" />
          <span className="grid flex-1 gap-2">
            <span className="cb-skeleton h-3 w-40 max-w-full rounded-full" />
            <span className="cb-skeleton h-2.5 w-24 rounded-full" />
          </span>
          <span className="cb-skeleton h-3 w-20 rounded-full" />
        </div>
      ))}
    </div>
  );
}

/** 管理列表：一块纸面，一行一条记录。没有表头，每一栏的内容自己说明自己。 */
export function Ledger<T extends { id: string }, V extends string = string>({
  line,
  searchText,
  openId,
  pageSizes = [20, 50, 100],
  ...props
}: CollectionProps<T, V> & {
  line: (row: T) => LedgerLine;
  searchText: (row: T) => string;
  /** 详情正开着的那一条。 */
  openId?: string | number | null;
  pageSizes?: number[];
}) {
  const list = useCollection(props, pageSizes, useTextSearch(searchText));
  if (list.failed) return null;
  if (list.blank) return <div className="cb-pane">{list.blank}</div>;
  return (
    <div ref={list.top} className="min-w-0 scroll-mt-(--shell-top)">
      <Paper toolbar={list.toolbar} footer={list.footer}>
        {list.visible.length > 0 && (
          <ul aria-label={props.label}>
            {list.visible.map((row) => {
              const content = line(row);
              return (
                <li key={row.id} data-selected={list.isPicked(row.id) || undefined} className="cb-line min-w-0">
                  <LedgerRow
                    line={content}
                    picking={list.picking}
                    picker={list.picker(row.id, content.name)}
                    record={props.label}
                    open={row.id === String(openId)}
                  />
                </li>
              );
            })}
          </ul>
        )}
        {list.loading ? <LedgerSkeleton /> : list.visible.length === 0 && list.nothing}
      </Paper>
      {list.batchBar}
    </div>
  );
}

export interface TileSlot {
  picker: ReactNode;
  picking: boolean;
  picked: boolean;
  /** 详情正开着。 */
  open: boolean;
  /** 当前的搜索词，小写，没有搜索时为空。 */
  query: string;
  /** 卡片里下一级记录的选择框。 */
  itemPicker: (id: string, name: string) => ReactNode;
  isItemPicked: (id: string) => boolean;
}

type TileWallProps<T extends { id: string }, V extends string> = CollectionProps<T, V> & {
  tile: (row: T, slot: TileSlot) => ReactNode;
  /** 和列表使用同一组搜索结果，在分页前统计。 */
  summary?: (rows: readonly T[]) => ReactNode;
  nameOf: (row: T) => string;
  /** 详情正开着的那一条。 */
  openId?: string | number | null;
  /** 网格的列数，按卡片墙自身的宽度（@container/wall）断点。 */
  className?: string;
  pageSizes?: number[];
};

/** 卡片墙：每条记录一张卡片，工具栏直接放在画布上。 */
export function TileWall<T extends { id: string }, V extends string = string>({
  searchText, ...props
}: TileWallProps<T, V> & { searchText: (row: T) => string }) {
  return <TileWallWithSearch {...props} search={useTextSearch(searchText)} />;
}

/** 搜索词也参与其他筛选时，由页面解析一次，卡片和汇总共用匹配结果。 */
export function TileWallWithSearch<T extends { id: string }, V extends string = string>({
  tile,
  summary,
  nameOf,
  openId,
  className,
  search,
  pageSizes = [24, 48, 96],
  ...props
}: TileWallProps<T, V> & { search: CollectionSearch<T> }) {
  const list = useCollection(props, pageSizes, search);
  if (list.failed) return null;
  if (list.blank) return <div className="cb-pane">{list.blank}</div>;
  return (
    <div ref={list.top} className="@container/wall min-w-0 scroll-mt-(--shell-top)">
      {list.toolbar && <div className={cn(TOOLBAR, 'mb-4')}>{list.toolbar}</div>}
      {list.filtered.length > 0 && summary?.(list.filtered)}
      {list.visible.length > 0 && (
        <ul aria-label={props.label} className={cn('grid gap-3.5', className ?? '@xl/wall:grid-cols-2 @4xl/wall:grid-cols-3')}>
          {list.visible.map((row) => (
            <li key={row.id} className="min-w-0">
              {tile(row, {
                picker: props.canPickRow?.(row) === false ? null : list.picker(row.id, nameOf(row)),
                picking: list.picking,
                picked: list.isPicked(row.id),
                open: row.id === String(openId),
                query: list.query,
                itemPicker: list.picker,
                isItemPicked: list.isPicked,
              })}
            </li>
          ))}
        </ul>
      )}
      {list.loading ? (
        <div className="cb-pane p-2"><LedgerSkeleton /></div>
      ) : (
        list.visible.length === 0 && <div className="cb-pane">{list.nothing}</div>
      )}
      {list.footer}
      {list.batchBar}
    </div>
  );
}
