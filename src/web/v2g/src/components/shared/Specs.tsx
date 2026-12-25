import type { ReactNode } from 'react';
import { Copy } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { copyText } from './ManagementUi';

/** 抽屉顶部的几块关键数值。没有值的不显示。 */
export function SpecTiles({ items }: { items: { label: string; value: ReactNode; title?: string }[] }) {
  const shown = items.filter((item) => item.value);
  if (shown.length === 0) return null;
  return (
    <dl className="grid auto-cols-fr grid-flow-col gap-2">
      {shown.map((item) => (
        <div key={item.label} title={item.title} className="min-w-0 rounded-[18px] bg-[var(--cb-well)] px-4 py-3.5">
          <dt className="cb-muted truncate text-xs">{item.label}</dt>
          <dd className="mt-1 truncate text-lg leading-tight font-semibold tracking-[-0.02em] tabular-nums">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** 一行一项的明细，名称在左、内容靠右。没有内容的不显示。 */
export function FactList({ items }: { items: { label: string; value: ReactNode }[] }) {
  return (
    <dl className="grid grid-cols-1 gap-3.5 text-sm">
      {items.filter((item) => item.value).map((item) => (
        <div key={item.label} className="flex items-baseline justify-between gap-6">
          <dt className="cb-muted shrink-0">{item.label}</dt>
          {/* 无空格的长名称在这里断行，不撑出抽屉。 */}
          <dd className="min-w-0 text-right font-medium break-words tabular-nums">{item.value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** 请求头、请求体等字段存的是 JSON 文本，展开后才好读。 */
function expandJson(key: string, value: unknown): unknown {
  if (!key.endsWith('Json') || typeof value !== 'string') return value;
  try {
    return JSON.parse(value) as unknown;
  } catch {
    return value;
  }
}

/** 原始记录，右上角可以复制。 */
export function RawRecord({ name, value }: { name: string; value: unknown }) {
  const text = JSON.stringify(value, expandJson, 2);
  return (
    <div className="relative">
      <pre translate="no" className="max-h-96 overflow-auto rounded-[18px] bg-[var(--cb-well)] p-4 pt-6 text-xs leading-relaxed">
        {text}
      </pre>
      <Button
        size="icon-xs"
        variant="secondary"
        className="absolute top-2.5 right-2.5"
        title="复制"
        aria-label={`复制${name}`}
        onClick={() => void copyText(text)}
      >
        <Copy />
      </Button>
    </div>
  );
}
