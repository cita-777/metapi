import { useRef, useState, type ReactNode } from 'react';
import { SlidersHorizontal, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
  Sheet,
  SheetBody,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/overlays';
import { SheetTrigger } from '@/components/ui/sheet';
import { useSidebar } from '@/components/ui/sidebar';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import type { FacetOption } from '@/lib/modelPresentation';
import { cn } from '@/lib/utils';

type FacetGroupConfig = {
  id: string;
  label: string;
  items: FacetOption[];
  initialLimit?: number;
  /** 有记录不属于任何选项时，单个选项也能缩小范围。 */
  showSingle?: boolean;
} & (
  | { multiple?: false; value: string | null; onChange: (value: string | null) => void }
  | { multiple: true; value: string[]; onChange: (value: string[]) => void }
);

/** 放在筛选面板里的其他控件，例如日期。 */
export interface FacetControlConfig {
  id: string;
  label: string;
  /** 生效时显示在按钮后面的文字，没有生效时为 null。 */
  value: string | null;
  onClear: () => void;
  control: ReactNode;
}

export interface SortConfig<V extends string = string> {
  value: V;
  onChange: (value: V) => void;
  items: { value: V; label: string }[];
}

function FacetIcon({ item, size }: { item: FacetOption; size: number }) {
  return item.brand ? <BrandAvatar brand={item.brand} size={size} /> : null;
}

const CHIP =
  'inline-flex h-8 max-w-56 cursor-pointer items-center gap-1.5 rounded-full px-3 text-xs font-semibold outline-none focus-visible:ring-2 focus-visible:ring-ring';
const chipTone = (active: boolean) =>
  active
    ? 'bg-[var(--cb-pill)] text-[var(--cb-on-pill)]'
    : 'bg-[var(--cb-well)] text-[var(--cb-muted)] hover:bg-[var(--cb-line)] hover:text-[var(--cb-text)]';

function FacetGroup({ group }: { group: FacetGroupConfig }) {
  const [expanded, setExpanded] = useState(false);
  const limit = group.initialLimit ?? 10;
  // 只多出一两项时直接显示，省一次点击。
  const collapsed = !expanded && group.items.length > limit + 2;
  const selected = (key: string) => group.multiple ? group.value.includes(key) : key === group.value;
  // 已选项占用折叠名额，超过上限也全部保留。
  const pinned = collapsed ? group.items.filter((item) => selected(item.key)) : [];
  let remaining = limit - pinned.length;
  const shown = collapsed ? group.items.filter((item) => selected(item.key) || remaining-- > 0) : group.items;
  return (
    <div role="group" aria-label={group.label} className="grid gap-2">
      <span className="cb-faint text-xs font-medium">{group.label}</span>
      <div className="flex flex-wrap gap-1.5">
        {shown.map((item) => {
          const active = selected(item.key);
          return (
            <button
              key={item.key}
              type="button"
              aria-pressed={active}
              onClick={() => {
                if (group.multiple) group.onChange(active ? group.value.filter((key) => key !== item.key) : [...group.value, item.key]);
                else group.onChange(active ? null : item.key);
              }}
              className={cn(CHIP, chipTone(active))}
            >
              <FacetIcon item={item} size={14} />
              <span translate={item.translate === false ? 'no' : undefined} title={item.label} className="truncate">
                {item.label}
              </span>
              {item.count !== undefined && <span className="tabular-nums opacity-60">{item.count.toLocaleString()}</span>}
            </button>
          );
        })}
        {shown.length < group.items.length && (
          <button type="button" onClick={() => setExpanded(true)} className={cn(CHIP, 'cb-faint hover:text-[var(--cb-text)]')}>
            {`还有 ${group.items.length - shown.length} 项`}
          </button>
        )}
      </div>
    </div>
  );
}

/** 列表的筛选和排序：平时只有一个按钮，生效的条件以小标签跟在后面。 */
export function FacetFilter<V extends string>({
  groups,
  controls = [],
  sort,
}: {
  groups: FacetGroupConfig[];
  controls?: FacetControlConfig[];
  sort?: SortConfig<V>;
}) {
  const { isNarrow } = useSidebar();
  const trigger = useRef<HTMLButtonElement>(null);
  /** 小标签清除后就消失，焦点回到“筛选”按钮。 */
  const clear = (run: () => void) => {
    run();
    trigger.current?.focus();
  };
  const active = groups.filter((group) => group.multiple ? group.value.length > 0 : group.value !== null);
  const shown = groups.filter((group) => group.items.length > (group.showSingle ? 0 : 1) || active.includes(group));
  if (shown.length === 0 && controls.length === 0 && !sort) return null;
  const fields = (
    <>
      {shown.map((group) => (
        <FacetGroup key={group.id} group={group} />
      ))}
      {controls.map((control) => (
        <div key={control.id} role="group" aria-label={control.label} className="grid justify-items-start gap-2">
          <span className="cb-faint text-xs font-medium">{control.label}</span>
          {control.control}
        </div>
      ))}
      {sort && (
        <div role="group" aria-label="排序" className="grid gap-2">
          <span className="cb-faint text-xs font-medium">排序</span>
          <div className="flex flex-wrap gap-1.5">
            {sort.items.map((item) => (
              <button
                key={item.value}
                type="button"
                aria-pressed={item.value === sort.value}
                onClick={() => sort.onChange(item.value)}
                className={cn(CHIP, chipTone(item.value === sort.value))}
              >
                {item.label}
              </button>
            ))}
          </div>
        </div>
      )}
    </>
  );
  const button = (
    <Button size="sm" variant="ghost">
      <SlidersHorizontal />
      筛选
    </Button>
  );
  return (
    <>
      {isNarrow ? (
        // 手机上按钮下方放不下面板，从底部展开。
        <Sheet>
          <SheetTrigger ref={trigger} render={button} />
          <SheetContent side="bottom" closeLabel="关闭筛选" finalFocus={trigger} className="max-h-[80dvh]">
            <SheetHeader>
              <SheetTitle>筛选</SheetTitle>
            </SheetHeader>
            <SheetBody className="grid content-start gap-5">{fields}</SheetBody>
          </SheetContent>
        </Sheet>
      ) : (
        <Popover>
          <PopoverTrigger ref={trigger} asChild>
            {button}
          </PopoverTrigger>
          <PopoverContent
            aria-label="筛选"
            align="start"
            sideOffset={8}
            // 选项多时在面板里滚动，不翻到按钮旁边去。
            collisionAvoidance={{ side: 'none', align: 'shift' }}
            className="max-h-[min(34rem,var(--available-height,100svh))] w-[min(32rem,calc(100vw-1.5rem))] gap-5 overflow-y-auto overscroll-contain p-5"
          >
            {fields}
          </PopoverContent>
        </Popover>
      )}
      {active.map((group) => {
        const item = group.items.find((option) => option.key === group.value);
        const text = group.multiple ? group.value.join(', ') : item?.label ?? group.value ?? undefined;
        return (
          <Button
            key={group.id}
            size="sm"
            variant="tinted"
            // 列表窄时排到搜索框的下一行。
            className="@max-3xl:order-1"
            aria-label={`清除${group.label}筛选`}
            onClick={() => clear(() => group.multiple ? group.onChange([]) : group.onChange(null))}
          >
            {item && <FacetIcon item={item} size={14} />}
            <span
              translate={group.multiple || item?.translate === false ? 'no' : undefined}
              title={text}
              className="max-w-40 truncate"
            >
              {text}
            </span>
            <X />
          </Button>
        );
      })}
      {controls.filter((control) => control.value !== null).map((control) => (
        <Button
          key={control.id}
          size="sm"
          variant="tinted"
          className="@max-3xl:order-1"
          aria-label={`清除${control.label}筛选`}
          onClick={() => clear(control.onClear)}
        >
          <span translate="no" className="tabular-nums">{control.value}</span>
          <X />
        </Button>
      ))}
    </>
  );
}
