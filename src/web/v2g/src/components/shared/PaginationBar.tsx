import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/controls';
import { cn } from '@/lib/utils';
import { formatInteger } from '../../../../domain/displayFormat';

export function PaginationBar({
  page,
  pageCount,
  pageSize,
  total,
  pageSizeOptions = [12, 24, 48, 96],
  onPageChange,
  onPageSizeChange,
  className,
}: {
  page: number;
  pageCount: number;
  pageSize: number;
  total: number;
  pageSizeOptions?: number[];
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  className?: string;
}) {
  // 一页就能放下时不需要翻页，也不需要改每页数量。
  if (total <= Math.min(...pageSizeOptions)) return null;
  const from = (page - 1) * pageSize + 1;
  const to = Math.min(page * pageSize, total);

  return (
    <nav
      aria-label="分页"
      className={cn('flex items-center justify-between gap-3 text-xs text-muted-foreground tabular-nums', className)}
    >
      <span>
        {formatInteger(from)}–{formatInteger(to)}
        <span className="cb-faint"> / {formatInteger(total)}</span>
      </span>
      <div className="flex items-center gap-1">
        <Select value={String(pageSize)} onValueChange={(v) => onPageSizeChange(Number(v))}>
          <SelectTrigger
            aria-label="每页显示数量"
            size="sm"
            className="h-8 bg-transparent text-xs text-muted-foreground max-sm:hidden"
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent align="end">
            {pageSizeOptions.map((n) => (
              <SelectItem key={n} value={String(n)}>
                {`每页 ${n}`}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button
          variant="ghost"
          size="icon-xs"
          aria-label="上一页"
          disabled={page <= 1}
          onClick={() => onPageChange(page - 1)}
        >
          <ChevronLeft className="size-4" />
        </Button>
        <Button
          variant="ghost"
          size="icon-xs"
          aria-label="下一页"
          disabled={page >= pageCount}
          onClick={() => onPageChange(page + 1)}
        >
          <ChevronRight className="size-4" />
        </Button>
      </div>
    </nav>
  );
}
