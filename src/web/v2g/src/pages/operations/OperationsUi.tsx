import { formatDateTimeLocal } from '../../../../domain/displayFormat';
import { useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { FilterBar } from '@/components/shared/FilterBar';
import { Dialog, DialogContent, DialogHeader, DialogTitle, DialogBody, DialogFooter } from '@/components/ui/overlays';
import { EmptyMessage } from '@/components/shared/ManagementUi';
import { PaginationBar } from '@/components/shared/PaginationBar';

export function ConfirmAction({ title, description, onConfirm, children, busy = false }: { title: string; description: string; onConfirm: () => void | Promise<void>; children?: ReactNode; busy?: boolean }) {
  const [open, setOpen] = useState(false);
  return <><Button variant="secondary" size="sm" disabled={busy} onClick={() => setOpen(true)}>{children ?? title}</Button>
    <Dialog open={open} onOpenChange={setOpen}><DialogContent><DialogHeader><DialogTitle>{title}</DialogTitle></DialogHeader><DialogBody><p className="text-sm leading-relaxed">{description}</p></DialogBody><DialogFooter><Button variant="ghost" onClick={() => setOpen(false)}>取消</Button><Button disabled={busy} onClick={() => { setOpen(false); void onConfirm(); }}>确认执行</Button></DialogFooter></DialogContent></Dialog>
  </>;
}

export function RecordGrid<T extends { id: number }>({ rows, columns }: { rows: T[]; columns: Array<{ label: string; render(row: T): ReactNode }> }) {
  if (rows.length === 0) return <EmptyMessage />;
  return <div className="cb-pane overflow-hidden"><div className="hidden overflow-x-auto md:block"><table className="w-full text-left text-sm"><thead className="border-b border-[var(--cb-line)] bg-[var(--cb-surface-2)]"><tr>{columns.map((column) => <th key={column.label} className="px-4 py-3 text-xs font-semibold">{column.label}</th>)}</tr></thead><tbody>{rows.map((row) => <tr key={row.id} className="border-b border-[var(--cb-line)] last:border-0">{columns.map((column) => <td key={column.label} className="max-w-xl break-words px-4 py-3 align-top">{column.render(row)}</td>)}</tr>)}</tbody></table></div><div className="divide-y divide-[var(--cb-line)] md:hidden">{rows.map((row) => <article key={row.id} className="space-y-3 p-4">{columns.map((column) => <div key={column.label} className="min-w-0"><p className="cb-faint mb-1 text-xs">{column.label}</p><div className="break-words text-sm">{column.render(row)}</div></div>)}</article>)}</div></div>;
}

export function QueryControls({ q, setQ, children }: { q: string; setQ(value: string): void; children?: ReactNode }) {
  return <FilterBar value={q} onValueChange={setQ} label="搜索记录" placeholder="搜索记录…">{children}</FilterBar>;
}
export function RecordPagination({ offset, limit, total, setOffset, setLimit }: { offset: number; limit: number; total: number; setOffset(value: number): void; setLimit(value: number): void }) {
  return <PaginationBar page={Math.floor(offset / limit) + 1} pageCount={Math.max(1, Math.ceil(total / limit))} pageSize={limit} total={total} pageSizeOptions={[20, 30, 50, 100]} onPageChange={(page) => setOffset((page - 1) * limit)} onPageSizeChange={(size) => { setOffset(0); setLimit(size); }} />;
}
export function downloadOperationsJson(name: string, value: unknown) {
  const url = URL.createObjectURL(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }));
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = `${name}.json`; anchor.click(); URL.revokeObjectURL(url);
}
export function dateLabel(value: string | null) {
  if (!value) return '未知';
  return formatDateTimeLocal(value);
}
