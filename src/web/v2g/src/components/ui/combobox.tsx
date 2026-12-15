import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ComponentProps,
  type ReactNode,
} from "react";
import { Combobox as BaseCombobox } from "@animate-ui/react/primitives/base-ui/combobox";
import { Combobox as PlainCombobox } from "@base-ui/react/combobox";
import { Check, ChevronDown } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from '../../../../i18n';

export const ComboboxRoot = BaseCombobox.Root;

// Animate UI 挂载时会逐项读取高亮层和勾选图标的样式。
const MAX_ANIMATED_ITEMS = 50;

export function ComboboxInputGroup({
  className,
  children,
  ...props
}: ComponentProps<typeof BaseCombobox.InputGroup>) {
  return (
    <BaseCombobox.InputGroup
      {...props}
      className={cn(
        "flex h-10 w-full items-center gap-1.5 rounded-xl border border-input bg-card px-3.5 transition-colors focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/30 dark:bg-input/30",
        className,
      )}
    >
      {children}
    </BaseCombobox.InputGroup>
  );
}

export function ComboboxInput({
  className,
  ...props
}: ComponentProps<typeof BaseCombobox.Input>) {
  return (
    <BaseCombobox.Input
      {...props}
      className={cn(
        "min-w-0 flex-1 border-none bg-transparent py-1 text-sm text-foreground outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed",
        className,
      )}
    />
  );
}

export function ComboboxTrigger({
  className,
  children,
  ...props
}: ComponentProps<typeof BaseCombobox.Trigger>) {
  const { t } = useI18n();
  return (
    <BaseCombobox.Trigger
      aria-label={t("展开选项")}
      {...props}
      className={cn(
        "inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded-md text-muted-foreground outline-none hover:text-foreground [&_svg]:transition-transform data-[popup-open]:[&_svg]:rotate-180",
        className,
      )}
    >
      {children ?? <ChevronDown className="size-3.5" />}
    </BaseCombobox.Trigger>
  );
}

export function ComboboxContent({
  children,
  className,
  sideOffset = 6,
  ...positionerProps
}: ComponentProps<typeof BaseCombobox.Positioner>) {
  return (
    <BaseCombobox.Portal>
      <BaseCombobox.Positioner
        sideOffset={sideOffset}
        collisionPadding={12}
        {...positionerProps}
        className="z-300 outline-none"
      >
        <BaseCombobox.Popup
          className={cn(
            "w-[var(--anchor-width,auto)] max-w-[var(--available-width,100vw)] origin-(--transform-origin) overflow-hidden rounded-xl bg-popover text-popover-foreground shadow-lg ring-1 ring-foreground/10 outline-none",
            className,
          )}
        >
          {children}
        </BaseCombobox.Popup>
      </BaseCombobox.Positioner>
    </BaseCombobox.Portal>
  );
}

export function ComboboxEmpty({
  className,
  ...props
}: ComponentProps<typeof BaseCombobox.Empty>) {
  return (
    <BaseCombobox.Empty
      {...props}
      className={cn(
        "py-6 text-center text-xs text-muted-foreground empty:hidden",
        className,
      )}
    />
  );
}

export function ComboboxList({
  className,
  ...props
}: ComponentProps<typeof BaseCombobox.List>) {
  return (
    <BaseCombobox.List
      {...props}
      className={cn(
        "max-h-[min(20rem,var(--available-height,100dvh))] scroll-py-1.5 overflow-y-auto overscroll-contain p-1 outline-none data-[empty]:p-0",
        className,
      )}
    />
  );
}

export function ComboboxItem({
  children,
  className,
  animateItem = true,
  ...props
}: ComponentProps<typeof BaseCombobox.Item> & { animateItem?: boolean }) {
  const { Item, ItemIndicator } = animateItem ? BaseCombobox : PlainCombobox;
  return (
    <Item
      {...props}
      className={cn(
        "flex min-h-7 cursor-pointer select-none items-center gap-2 rounded-md px-2 py-1.5 text-sm text-popover-foreground outline-none data-[highlighted]:bg-accent data-[highlighted]:text-accent-foreground data-[disabled]:opacity-50",
        className,
      )}
    >
      <span className="flex size-3.5 shrink-0 items-center justify-center">
        <ItemIndicator>
          <Check className="size-3.5" strokeWidth={2.5} />
        </ItemIndicator>
      </span>
      {children}
    </Item>
  );
}

export interface ComboOption {
  value: string;
  label: string;
  description?: string;
  group?: string;
  icon?: ReactNode;
  disabled?: boolean;
  translate?: boolean;
}

export function Combobox({
  options,
  value,
  disabled,
  onValueChange,
  placeholder,
  searchPlaceholder,
  emptyText = "没有匹配项",
  translateLabels = true,
  className,
  "aria-label": label,
}: {
  options: ComboOption[];
  disabled?: boolean;
  value: string;
  onValueChange: (v: string) => void;
  placeholder?: string;
  searchPlaceholder?: string;
  emptyText?: string;
  translateLabels?: boolean;
  className?: string;
  "aria-label"?: string;
}) {
  const [query, setQuery] = useState("");
  // 按原始列表长度判断，避免搜索时切换组件并重新挂载匹配项。
  const isLongList = options.length > MAX_ANIMATED_ITEMS;
  const [closingItems, setClosingItems] = useState<ComboOption[] | null>(null);
  // onOpenChangeComplete 触发时列表可能仍在 DOM 中，等实际卸载后再释放。
  const listRef = useCallback((list: HTMLDivElement | null) => {
    if (!list) setClosingItems(null);
  }, []);
  const { t } = useI18n();
  useEffect(() => setQuery(""), [value]);
  const displayOptions = useMemo(() => options.map((option) => ({
    ...option,
    label: translateLabels && option.translate !== false ? t(option.label) : option.label,
  })), [options, t, translateLabels]);
  const selected = displayOptions.find((option) => option.value === value);
  const shown = useMemo(() => {
    const filterQuery = query.toLowerCase();
    if (!filterQuery) return displayOptions;
    return displayOptions.filter((o) =>
      `${o.label} ${o.value} ${o.description ?? ""}`.toLowerCase().includes(filterQuery),
    );
  }, [displayOptions, query]);
  return (
    <BaseCombobox.Root
      disabled={disabled}
      items={closingItems ?? displayOptions}
      filteredItems={closingItems ?? shown}
      value={selected ?? null}
      isItemEqualToValue={(a, b) => a.value === b.value}
      onOpenChange={(open) => {
        // Base UI 回填选中标签时可能绕过 filteredItems，退出期间让 items 也保留筛选结果。
        setClosingItems(!open && isLongList && shown.length < displayOptions.length ? shown : null);
        if (!open) setQuery("");
      }}
      onValueChange={(o) => {
        if (o) { onValueChange(o.value); setQuery(""); }
      }}
      itemToStringLabel={(o) => o.label}
      inputValue={query}
      onInputValueChange={setQuery}
      autoHighlight
    >
      <ComboboxInputGroup data-slot="combobox" className={cn("min-w-0 w-full", className)}>
        <ComboboxInput
          translate="no"
          aria-label={label ? t(label) : label}
          title={selected?.label}
          placeholder={
            selected?.label ??
            (placeholder ? t(placeholder) : searchPlaceholder ? t(searchPlaceholder) : undefined)
          }
        />
        <ComboboxTrigger />
      </ComboboxInputGroup>
      <ComboboxContent className="max-w-[calc(100vw-2rem)]">
        <ComboboxEmpty>{t(emptyText)}</ComboboxEmpty>
        <ComboboxList ref={listRef}>
          {(o: ComboOption) => (
            <ComboboxItem
              key={o.value}
              value={o}
              disabled={o.disabled}
              animateItem={!isLongList}
            >
              {o.icon}
              <span className="flex min-w-0 flex-col">
                <span translate="no" title={o.label} className="truncate">{o.label}</span>
                {o.description && (
                  <span className="truncate text-xs opacity-60">
                    {o.description}
                  </span>
                )}
              </span>
            </ComboboxItem>
          )}
        </ComboboxList>
      </ComboboxContent>
    </BaseCombobox.Root>
  );
}
