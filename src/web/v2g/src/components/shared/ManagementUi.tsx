import {
  useDeferredValue,
  useId,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { Plus, Trash2 } from "lucide-react";
import { toast } from "@/components/ui/toast";
import { Badge } from "@/components/ui/primitives";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
} from "@/components/ui/primitives";
import { Combobox } from "@/components/ui/combobox";
import { FilterBar } from "./FilterBar";
import { Checkbox } from "@/components/ui/controls";
import { Switch } from "@/components/ui/controls";
import { useSidebar } from "@/components/ui/sidebar";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/controls";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
  SheetBody,
  SheetFooter,
} from "@/components/ui/overlays";
import {
  ConfirmationPopover,
  ConfirmationPopoverTrigger,
  ConfirmationPopoverContent,
} from "@/components/ui/overlays";
import { PaginationBar } from "./PaginationBar";
import { PiMascot } from "./PiMascot";
import { CorbelLand, CorbelRiseTitle } from "@/components/ui/corbel-dashboard";
import { cn } from "@/lib/utils";
import { formatCompactNumber, formatInteger } from '../../../../domain/displayFormat';
import { STATUS_META, type Status } from "@/types";
import { formatMessage, useI18n } from '../../../../i18n';

export function PageHeading({
  title,
  description,
  action,
  extra,
}: {
  title: string;
  description: string;
  action?: ReactNode;
  extra?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 pb-0.5">
      <div className="min-w-0 basis-72 flex-1">
        <div className="flex flex-wrap items-center gap-3">
          <CorbelRiseTitle text={title} />
          {extra}
        </div>
        <p className="cb-muted mt-1.5 text-sm leading-relaxed">
          {description}
        </p>
      </div>
      {action && (
        <div className="flex flex-wrap items-center gap-2">{action}</div>
      )}
    </div>
  );
}
export function CreateButton({
  children,
  onClick,
}: {
  children: ReactNode;
  onClick: () => void;
}) {
  return (
    <Button onClick={onClick} size="sm">
      <Plus />
      {children}
    </Button>
  );
}
export function Stats({
  items,
}: {
  items: { label: string; value: ReactNode; hint?: string; title?: string }[];
}) {
  return (
    <div
      className={cn(
        "grid gap-3.5",
        items.length <= 2
          ? "grid-cols-1 sm:grid-cols-2"
          : items.length === 3
            ? "grid-cols-1 sm:grid-cols-3"
            : "grid-cols-2 xl:grid-cols-4",
      )}
    >
      {items.map((item, idx) => (
        <CorbelLand
          key={item.label}
          index={idx}
          as="div"
          className={cn(
            idx === 0 ? "cb-tile cb-sky" : "cb-pane",
            "min-w-0 px-5 py-[18px] max-sm:px-3.5",
          )}
        >
          <p className="cb-muted text-control font-semibold">{item.label}</p>
          {/* 数值和说明单行截断，悬停 title 显示全文；数字的 title 是完整整数。 */}
          <p
            title={item.title ?? (typeof item.value === 'number' ? formatInteger(item.value) : typeof item.value === 'string' ? item.value : undefined)}
            className="mt-2 truncate text-2xl font-semibold leading-[1.1] tracking-[-0.025em] tabular-nums"
          >
            {typeof item.value === 'number' ? formatCompactNumber(item.value) : item.value}
          </p>
          {item.hint && (
            <p title={item.hint} className="cb-faint mt-1.5 truncate text-xs">{item.hint}</p>
          )}
        </CorbelLand>
      ))}
    </div>
  );
}
export function Section({
  title,
  description,
  children,
  action,
  className,
  contentClassName,
}: {
  title: string;
  description?: string;
  children: ReactNode;
  action?: ReactNode;
  className?: string;
  contentClassName?: string;
}) {
  return (
    <Card elevation="flat" className={cn("h-full", className)}>
      <CardHeader className="flex-row items-start justify-between gap-3">
        <div className="min-w-0">
          <CardTitle className="text-base">{title}</CardTitle>
          {description && (
            <p className="cb-faint mt-1 text-xs leading-relaxed">
              {description}
            </p>
          )}
        </div>
        {action}
      </CardHeader>
      <CardContent
        className={cn("flex flex-1 flex-col gap-4", contentClassName)}
      >
        {children}
      </CardContent>
    </Card>
  );
}
export function Field({
  label,
  children,
  hint,
}: {
  label: string;
  children: ReactNode;
  hint?: string;
}) {
  return (
    <label className="grid min-w-0 gap-2 text-sm">
      <span className="font-medium">{label}</span>
      {children}
      {hint && (
        <span className="text-xs leading-relaxed text-muted-foreground">
          {hint}
        </span>
      )}
    </label>
  );
}
export function Choice({
  value,
  onChange,
  options,
  label,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string; translate?: boolean }[];
  label: string;
  className?: string;
}) {
  const { t } = useI18n();
  const selected = options.find((option) => option.value === value);
  if (options.length > 15) return (
    <Combobox options={options} value={value} onValueChange={onChange}
      aria-label={label} searchPlaceholder="搜索选项…" className={className} />
  );
  return (
    <Select value={value} onValueChange={onChange}>
      <SelectTrigger
        data-slot="choice-trigger"
        aria-label={t(label)}
        className={cn("w-full min-w-0", className)}
      >
        <SelectValue className="min-w-0 truncate" title={selected?.translate === false ? selected.label : t(selected?.label ?? '')} translate={selected?.translate === false ? 'no' : undefined} />
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value} translate={o.translate === false ? 'no' : undefined}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
export function Toggle({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  hint?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (v: boolean) => void;
}) {
  const id = useId();
  return (
    <div className="flex items-center justify-between gap-4 py-2">
      <label htmlFor={id} className="min-w-0 text-sm">
        <span className="font-medium">{label}</span>
        {hint && (
          <span className="mt-1 block text-xs text-muted-foreground">
            {hint}
          </span>
        )}
      </label>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </div>
  );
}
export function StatusBadge({ status }: { status: Status }) {
  const meta = STATUS_META[status];
  return (
    <Badge variant={meta.badgeVariant}>
      <span className={`size-1.5 rounded-full ${meta.dotClass}`} />
      {meta.label}
    </Badge>
  );
}
export function Editor({
  title,
  description = "更改将在服务器保存，并用于后续请求。",
  children,
  onClose,
  onSave,
  error,
  saveLabel = "保存更改",
  saving = false,
}: {
  title: string;
  description?: string;
  children?: ReactNode;
  onClose: () => void;
  onSave?: () => void;
  error?: string;
  saveLabel?: string;
  saving?: boolean;
}) {
  const id = useId();
  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <SheetContent
        side="right"
        className="w-full sm:max-w-xl"
        closeLabel={`关闭${title}`}
      >
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>{description}</SheetDescription>
        </SheetHeader>
        <SheetBody>
          <form
            id={id}
            className="space-y-5 pb-6"
            onSubmit={(e) => {
              e.preventDefault();
              onSave?.();
            }}
          >
            {children}
            {error && (
              <p
                role="alert"
                className="rounded-xl bg-[var(--cb-down-soft)] px-3.5 py-2.5 text-xs font-medium text-[var(--cb-down)]"
              >
                {error}
              </p>
            )}
          </form>
        </SheetBody>
        <SheetFooter className="flex-row justify-end">
          <Button variant="ghost" onClick={onClose}>
            {onSave ? "取消" : "关闭"}
          </Button>
          {onSave && (
            <Button type="submit" form={id} disabled={saving}>
              {saving ? "保存中…" : saveLabel}
            </Button>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
export function DeleteAction({
  title,
  description,
  onConfirm,
}: {
  title: string;
  description: string;
  onConfirm: () => void;
}) {
  const { t } = useI18n();
  return (
    <ConfirmationPopover>
      <ConfirmationPopoverTrigger asChild>
        <Button size="icon-xs" variant="ghost" translate="no" aria-label={`${t('删除')} ${title}`}>
          <Trash2 />
        </Button>
      </ConfirmationPopoverTrigger>
      <ConfirmationPopoverContent
        title={<>{t('删除')} <span translate="no">{title}</span>?</>}
        description={description}
        confirmLabel="确认删除"
        cancelLabel="取消"
        onConfirm={onConfirm}
      />
    </ConfirmationPopover>
  );
}
export function EmptyMessage({
  children = "没有匹配的记录，试试其他筛选条件。",
  state = "unknown",
}: {
  children?: ReactNode;
  state?: "idle" | "working" | "success" | "warning" | "error" | "unknown";
}) {
  return (
    <div className="flex flex-col items-center gap-3 py-12 text-center text-sm text-muted-foreground">
      <PiMascot state={state} size={76} follow />
      <p>{children}</p>
    </div>
  );
}
export async function copyText(value: string) {
  try {
    await navigator.clipboard.writeText(value);
    toast.success("已复制");
  } catch {
    toast.error("未能访问剪贴板，请手动复制");
  }
}
export function RecordList<T extends { id: string }>({
  rows,
  columns,
  searchText,
  label,
  filters,
  batch,
  initialQuery = "",
}: {
  rows: T[];
  columns: {
    label: string;
    render: (row: T) => ReactNode;
    className?: string;
  }[];
  searchText: (row: T) => string;
  label: string;
  filters?: ReactNode;
  batch?: (ids: string[], clear: () => void) => ReactNode;
  initialQuery?: string;
}) {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const [q, setQ] = useState(initialQuery);
  const query = useDeferredValue(q);
  const [page, setPage] = useState(1);
  const [size, setSize] = useState(20);
  const [selection, setSelection] = useState<string[]>([]);
  const filtered = useMemo(() => {
    const needle = query.trim().toLowerCase();
    return needle
      ? rows.filter((r) => searchText(r).toLowerCase().includes(needle))
      : rows;
  }, [rows, query, searchText]);
  const count = Math.max(1, Math.ceil(filtered.length / size));
  const current = Math.min(page, count);
  const visible = filtered.slice((current - 1) * size, current * size);
  const ids = selection.filter((id) => rows.some((r) => r.id === id));
  const toggle = (id: string) =>
    setSelection((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  return (
    <div className="min-w-0 space-y-3.5">
      <FilterBar
        label={formatMessage('搜索 {label}', { label: t(label) }, t)}
        placeholder={formatMessage('搜索 {label}…', { label: t(label) }, t)}
        value={q}
        onValueChange={(value) => { setQ(value); setPage(1); }}
        trailing={<span className="cb-well cb-muted rounded-full px-2.5 py-1 text-xs font-semibold tabular-nums">{filtered.length.toLocaleString()} 项</span>}
      >
        {filters}
      </FilterBar>
      {batch && ids.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 rounded-[18px] bg-[var(--cb-primary-soft)] px-4 py-2.5 text-control font-medium text-[var(--cb-primary-ink)]">
          <span className="font-semibold">已选 {ids.length} 项</span>
          {batch(ids, () => setSelection([]))}
        </div>
      )}
      <Card
        material="thick"
        elevation="flat"
        className="gap-0 overflow-hidden py-0"
      >
        {!isNarrow ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-[var(--cb-line)] bg-[var(--cb-surface-2)] text-xs font-semibold text-[var(--cb-muted)]">
                <tr>
                  {batch && (
                    <th className="w-11 py-2.5 pl-5 pr-2">
                      <Checkbox
                        aria-label={`全选当前页${label}`}
                        checked={
                          visible.length > 0 &&
                          visible.every((r) => ids.includes(r.id))
                        }
                        onCheckedChange={(checked) =>
                          setSelection((prev) =>
                            checked
                              ? [
                                  ...new Set([
                                    ...prev,
                                    ...visible.map((r) => r.id),
                                  ]),
                                ]
                              : prev.filter(
                                  (id) => !visible.some((r) => r.id === id),
                                ),
                          )
                        }
                      />
                    </th>
                  )}
                  {columns.map((c) => (
                    <th
                      key={c.label}
                      className={`whitespace-nowrap px-4 py-2.5 font-semibold first:pl-5 last:pr-5 ${c.className ?? ""}`}
                    >
                      {c.label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--cb-line)]">
                {visible.map((row) => (
                  <tr key={row.id} className="cb-row">
                    {batch && (
                      <td className="py-3 pl-5 pr-2">
                        <Checkbox
                          aria-label={`选择 ${row.id}`}
                          checked={ids.includes(row.id)}
                          onCheckedChange={() => toggle(row.id)}
                        />
                      </td>
                    )}
                    {columns.map((c) => (
                      <td
                        key={c.label}
                        className={`px-4 py-3 first:pl-5 last:pr-5 ${c.className ?? ""}`}
                      >
                        {c.render(row)}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="divide-y divide-[var(--cb-line)]">
            {visible.map((row) => (
              <article key={row.id} className="space-y-3 p-4">
                {batch && (
                  <Checkbox
                    aria-label={`选择 ${row.id}`}
                    checked={ids.includes(row.id)}
                    onCheckedChange={() => toggle(row.id)}
                  />
                )}
                {columns.map((c, i) => (
                  <div
                    key={c.label}
                    className={
                      i === 0
                        ? "font-semibold text-[var(--cb-text)]"
                        : "flex items-start justify-between gap-4 text-sm"
                    }
                  >
                    {i > 0 && (
                      <span className="cb-faint shrink-0 text-xs font-medium">
                        {c.label}
                      </span>
                    )}
                    <div className="min-w-0 break-words">{c.render(row)}</div>
                  </div>
                ))}
              </article>
            ))}
          </div>
        )}
        {filtered.length === 0 && <EmptyMessage />}
      </Card>
      <PaginationBar
        page={current}
        pageCount={count}
        total={filtered.length}
        pageSize={size}
        pageSizeOptions={[10, 20, 40]}
        onPageChange={setPage}
        onPageSizeChange={(v) => {
          setSize(v);
          setPage(1);
        }}
      />
    </div>
  );
}
