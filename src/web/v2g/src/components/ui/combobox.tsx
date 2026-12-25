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
        "flex h-11 w-full items-center gap-1.5 rounded-control border border-transparent bg-muted pr-3.5 pl-4 transition-colors hover:bg-[var(--cb-line)] focus-within:border-ring focus-within:bg-card focus-within:ring-3 focus-within:ring-ring/15 has-[input[aria-invalid=true]]:border-destructive has-[input[aria-invalid=true]]:ring-3 has-[input[aria-invalid=true]]:ring-destructive/20 dark:has-[input[aria-invalid=true]]:border-destructive/50 dark:has-[input[aria-invalid=true]]:ring-destructive/40",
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
        "min-w-0 flex-1 border-none bg-transparent py-1 text-sm text-ellipsis text-foreground outline-none placeholder:text-muted-foreground disabled:cursor-not-allowed",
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
            "w-[var(--anchor-width,auto)] max-w-[var(--available-width,100vw)] origin-(--transform-origin) overflow-hidden rounded-[18px] bg-popover text-popover-foreground shadow-[var(--cb-shadow-pop)] ring-1 ring-foreground/8 outline-none",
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
        "max-h-[min(20rem,var(--available-height,100dvh))] scroll-py-1.5 overflow-y-auto overscroll-contain p-1.5 outline-none data-[empty]:p-0",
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
        "flex min-h-9 cursor-pointer select-none items-center gap-2 rounded-xl px-2.5 py-1.5 text-sm text-popover-foreground outline-none data-[highlighted]:bg-accent data-[highlighted]:text-accent-foreground data-[disabled]:opacity-50",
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
  customHint,
  start,
  display,
  className,
  popupClassName,
  "aria-label": label,
  "aria-invalid": invalid,
  "aria-describedby": describedBy,
}: {
  options: ComboOption[];
  disabled?: boolean;
  value: string;
  onValueChange: (v: string) => void;
  placeholder?: string;
  searchPlaceholder?: string;
  emptyText?: string;
  translateLabels?: boolean;
  /** 允许直接使用列表里没有的内容，这句话写在那一项下面。 */
  customHint?: string;
  /** 放在当前值前面，例如品牌图标。 */
  start?: ReactNode;
  /** 位置窄时代替当前值显示的短名称。 */
  display?: string;
  className?: string;
  popupClassName?: string;
  "aria-label"?: string;
  "aria-invalid"?: boolean;
  "aria-describedby"?: string;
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
    const custom = query.trim();
    // 回车选中第一项，名称完全相同的要排在最前，否则会选成名字更长的另一项。
    const exact = (o: ComboOption) => Number([o.value, o.label].some((text) => text.toLowerCase() === custom.toLowerCase()));
    const matched = displayOptions
      .filter((o) => `${o.label} ${o.value} ${o.description ?? ""}`.toLowerCase().includes(filterQuery))
      .sort((a, b) => exact(b) - exact(a));
    return customHint && custom && !displayOptions.some((o) => o.value === custom)
      ? [...matched, { value: custom, label: custom, description: t(customHint) }]
      : matched;
  }, [customHint, displayOptions, query, t]);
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
        {start}
        <ComboboxInput
          translate="no"
          aria-label={label ? t(label) : label}
          aria-invalid={invalid || undefined}
          aria-describedby={describedBy}
          title={selected?.label}
          // 列表收起或没有匹配项时，Base UI 会放行回车，外层表单就被提交了。
          onKeyDown={(event) => {
            if (event.key === "Enter") event.preventDefault();
          }}
          // 选中的值显示在 placeholder 里，用正文颜色，避免看起来像还没有选。
          className={selected ? "placeholder:text-foreground" : undefined}
          placeholder={
            (selected && display) ||
            selected?.label ||
            (placeholder ? t(placeholder) : searchPlaceholder ? t(searchPlaceholder) : undefined)
          }
        />
        <ComboboxTrigger />
      </ComboboxInputGroup>
      <ComboboxContent className={cn("max-w-[calc(100vw-2rem)]", popupClassName)}>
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
