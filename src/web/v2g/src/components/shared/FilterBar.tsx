import type { ReactNode } from 'react';
import { SearchField } from '@/components/ui/controls';

/** 列表筛选统一入口：搜索先占剩余空间，筛选胶囊按实际宽度换行。 */
export function FilterBar({ value, onValueChange, label, placeholder, children, trailing }: {
  value: string;
  onValueChange(value: string): void;
  label: string;
  placeholder: string;
  children?: ReactNode;
  trailing?: ReactNode;
}) {
  return (
    <div data-slot="filter-bar" className="flex min-w-0 flex-wrap items-center gap-2.5 [&>[data-slot=choice-trigger]]:w-auto [&>[data-slot=choice-trigger]]:max-w-full [&>[data-slot=choice-trigger]]:rounded-full [&>[data-slot=choice-trigger]]:px-3.5 [&>[data-slot=combobox]]:w-48 [&>[data-slot=combobox]]:max-w-full [&>[data-slot=combobox]]:rounded-full">
      <SearchField
        aria-label={label}
        placeholder={placeholder}
        value={value}
        onValueChange={onValueChange}
        className="min-w-0 basis-72 grow max-sm:basis-full"
      />
      {children}
      {trailing}
    </div>
  );
}
