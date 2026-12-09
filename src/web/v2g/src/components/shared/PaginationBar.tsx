import {
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/controls';

export function PaginationBar({
  page,
  pageCount,
  pageSize,
  total,
  pageSizeOptions = [12, 24, 48, 96],
  onPageChange,
  onPageSizeChange,
}: {
  page: number;
  pageCount: number;
  pageSize: number;
  total: number;
  pageSizeOptions?: number[];
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
}) {
  if (total === 0) return null;
  const start = (page - 1) * pageSize + 1;
  const end = Math.min(total, page * pageSize);

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-xs text-muted-foreground tabular-nums">
      <span>
        显示第 <strong className="font-medium text-foreground">{start}</strong>–
        <strong className="font-medium text-foreground">{end}</strong> 项，共{' '}
        <strong className="font-medium text-foreground">
          {total.toLocaleString()}
        </strong>{' '}
        项
      </span>

      <div className="flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-2">
          <span>每页</span>
          <Select
            value={String(pageSize)}
            onValueChange={(v) => onPageSizeChange(Number(v))}
          >
            <SelectTrigger
              aria-label="每页显示数量"
              size="sm"
              className="w-[4.75rem]"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent align="end">
              {pageSizeOptions.map((n) => (
                <SelectItem key={n} value={String(n)}>
                  {n}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>

        <span className="min-w-[5.5rem] text-center">
          第 <strong className="font-medium text-foreground">{page}</strong> /{' '}
          {pageCount} 页
        </span>

        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="secondary"
            size="icon-xs"
            aria-label="第一页"
            disabled={page <= 1}
            onClick={() => onPageChange(1)}
            className="max-sm:hidden"
          >
            <ChevronsLeft />
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="icon-xs"
            aria-label="上一页"
            disabled={page <= 1}
            onClick={() => onPageChange(page - 1)}
          >
            <ChevronLeft />
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="icon-xs"
            aria-label="下一页"
            disabled={page >= pageCount}
            onClick={() => onPageChange(page + 1)}
          >
            <ChevronRight />
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="icon-xs"
            aria-label="最后一页"
            disabled={page >= pageCount}
            onClick={() => onPageChange(pageCount)}
            className="max-sm:hidden"
          >
            <ChevronsRight />
          </Button>
        </div>
      </div>
    </div>
  );
}
