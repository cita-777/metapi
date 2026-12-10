import {
  Children,
  isValidElement,
  useRef,
  type ComponentProps,
  type ReactElement,
  type ReactNode,
} from "react";
import { NumberField as BaseNumberField } from "@base-ui/react/number-field";
import { Minus, Plus, Search, X } from "lucide-react";
import { Checkbox as ShadcnCheckbox } from "./checkbox";
import {
  Collapsible as ShadcnCollapsible,
  CollapsibleContent as ShadcnCollapsibleContent,
  CollapsibleTrigger as ShadcnCollapsibleTrigger,
} from "./collapsible";
import { Input as ShadcnInput } from "./input";
import { Progress as ShadcnProgress } from "./progress";
import {
  Select as ShadcnSelect,
  SelectContent as ShadcnSelectContent,
  SelectItem as ShadcnSelectItem,
  SelectTrigger as ShadcnSelectTrigger,
  SelectValue as ShadcnSelectValue,
} from "./select";
import { Separator as ShadcnSeparator } from "./separator";
import { Slider as ShadcnSlider } from "./slider";
import { Switch as ShadcnSwitch } from "./switch";
import {
  Tabs as ShadcnTabs,
  TabsContent as ShadcnTabsContent,
  TabsList as ShadcnTabsList,
  TabsTrigger as ShadcnTabsTrigger,
} from "./tabs";
import { nativeButtonFor } from "./button";
import { cn } from "@/lib/utils";

export function WorkbenchInput({
  className,
  start,
  end,
  ...props
}: ComponentProps<"input"> & { start?: ReactNode; end?: ReactNode }) {
  if (!start && !end) {
    return <ShadcnInput {...props} className={className} />;
  }
  return (
    <div className={cn("relative flex min-w-0 items-center", className)}>
      {start && (
        <span className="pointer-events-none absolute left-3 z-[1] flex items-center text-muted-foreground">
          {start}
        </span>
      )}
      <ShadcnInput
        {...props}
        className={cn(
          start && "pl-8.5",
          end && "pr-8",
          className?.includes("rounded-full") && "rounded-full",
        )}
      />
      {end && (
        <span className="absolute right-2 z-[1] flex items-center">{end}</span>
      )}
    </div>
  );
}
export { WorkbenchInput as Input };

export const Switch = ShadcnSwitch;
export const Separator = ShadcnSeparator;

export function Checkbox({
  checked,
  ...props
}: Omit<ComponentProps<typeof ShadcnCheckbox>, "checked"> & {
  checked?: boolean | "indeterminate";
}) {
  return (
    <ShadcnCheckbox
      {...props}
      checked={checked === true}
      indeterminate={checked === "indeterminate"}
    />
  );
}

export function SearchField({
  value,
  onValueChange,
  cancelLabel = "取消",
  size,
  showCancel,
  className,
  ref,
  ...props
}: Omit<ComponentProps<"input">, "onChange" | "size"> & {
  onValueChange?: (v: string) => void;
  cancelLabel?: string;
  size?: string;
  showCancel?: string;
}) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  return (
    <div className={cn("relative flex min-w-0 items-center", className)}>
      <Search
        className="pointer-events-none absolute left-3 z-[1] size-3.5 shrink-0 text-muted-foreground"
        aria-hidden="true"
      />
      <ShadcnInput
        {...props}
        ref={(node) => {
          inputRef.current = node;
          if (typeof ref === "function") return ref(node);
          if (ref) ref.current = node;
        }}
        type="search"
        value={value}
        onChange={(e) => onValueChange?.(e.target.value)}
        className="w-full rounded-full pl-8.5 pr-8"
      />
      {value ? (
        <button
          type="button"
          aria-label="清除搜索"
          className="absolute right-2 z-[1] inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded-full text-muted-foreground hover:bg-muted hover:text-foreground"
          onClick={() => {
            onValueChange?.("");
            inputRef.current?.focus();
          }}
        >
          <X className="size-3" />
        </button>
      ) : null}
    </div>
  );
}

export function Select({
  onValueChange,
  children,
  ...props
}: Omit<ComponentProps<typeof ShadcnSelect<string>>, "onValueChange"> & {
  onValueChange?: (v: string) => void;
}) {
  const items: Record<string, ReactNode> = {};
  const collect = (nodes: ReactNode) =>
    Children.forEach(nodes, (node) => {
      if (!isValidElement<{ value?: string; children?: ReactNode }>(node))
        return;
      if (
        (node.type === SelectItem || node.type === ShadcnSelectItem) &&
        node.props.value !== undefined
      ) {
        items[node.props.value] = node.props.children;
      } else {
        collect(node.props.children);
      }
    });
  collect(children);
  return (
    <ShadcnSelect
      {...props}
      items={items}
      onValueChange={(v) => {
        if (v !== null) onValueChange?.(v);
      }}
    >
      {children}
    </ShadcnSelect>
  );
}

export const SelectValue = ShadcnSelectValue;
export const SelectItem = ShadcnSelectItem;

export function SelectTrigger({
  size,
  variant,
  ...props
}: Omit<ComponentProps<typeof ShadcnSelectTrigger>, "size"> & {
  size?: string;
  variant?: string;
}) {
  return (
    <ShadcnSelectTrigger
      {...props}
      size={size === "sm" ? "sm" : "default"}
    />
  );
}

export function SelectContent({
  alignItemWithTrigger = false,
  ...props
}: ComponentProps<typeof ShadcnSelectContent>) {
  return (
    <ShadcnSelectContent
      alignItemWithTrigger={alignItemWithTrigger}
      {...props}
    />
  );
}

export const Tabs = ShadcnTabs;
export const TabsContent = ShadcnTabsContent;
export const TabsList = ShadcnTabsList;
export const TabsTrigger = ShadcnTabsTrigger;

export function SegmentedControl({
  children,
  onValueChange,
  size,
  shape,
  className,
  ...props
}: Omit<ComponentProps<typeof ShadcnTabs>, "onValueChange" | "className"> & {
  onValueChange?: (v: string) => void;
  size?: string;
  shape?: string;
  className?: string;
}) {
  return (
    <ShadcnTabs
      {...props}
      className={cn("w-fit min-w-0", className)}
      onValueChange={(v) => onValueChange?.(String(v))}
    >
      <ShadcnTabsList
        className={cn(
          "w-full rounded-full",
          size === "sm" ? "h-9" : "h-10",
        )}
      >
        {children}
      </ShadcnTabsList>
    </ShadcnTabs>
  );
}

export function SegmentedControlItem({
  className,
  ...props
}: ComponentProps<typeof ShadcnTabsTrigger>) {
  return (
    <ShadcnTabsTrigger
      {...props}
      className={cn("px-3.5 text-control", className)}
    />
  );
}

export function Slider({
  value,
  onValueChange,
  onValueCommitted,
  valueBubble,
  "aria-label": label,
  className,
  ...props
}: Omit<
  ComponentProps<typeof ShadcnSlider>,
  "value" | "onValueChange" | "onValueCommitted"
> & {
  value: number[];
  valueBubble?: boolean;
  onValueChange?: (v: number[]) => void;
  onValueCommitted?: (v: number[]) => void;
}) {
  return (
    <ShadcnSlider
      {...props}
      aria-label={label}
      valueBubble={valueBubble}
      value={value}
      onValueChange={(v) => onValueChange?.(Array.isArray(v) ? v : [v])}
      onValueCommitted={
        onValueCommitted
          ? (v) => onValueCommitted(Array.isArray(v) ? v : [v])
          : undefined
      }
      className={className}
    />
  );
}

export function Stepper({
  value,
  onValueChange,
  formatValue,
  size,
  "aria-label": label,
  ...props
}: Omit<
  ComponentProps<typeof BaseNumberField.Root>,
  "value" | "onValueChange"
> & {
  value: number;
  onValueChange: (v: number) => void;
  formatValue?: (v: number) => string;
  size?: string;
  "aria-label"?: string;
}) {
  return (
    <BaseNumberField.Root
      {...props}
      data-slot="stepper"
      value={value}
      onValueChange={(v) => onValueChange(v ?? 0)}
    >
      <BaseNumberField.Group
        className={cn(
          "inline-flex w-28 items-center overflow-hidden rounded-lg border border-input bg-card transition-colors focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/30 dark:bg-input/30",
          size === "sm" ? "h-8" : "h-9",
        )}
      >
        <BaseNumberField.Decrement
          aria-label={`减少${label ?? "数值"}`}
          className="inline-flex h-full w-8 shrink-0 cursor-pointer items-center justify-center text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
        >
          <Minus className="size-3.5" />
        </BaseNumberField.Decrement>
        <BaseNumberField.Input
          aria-label={label}
          className="h-full w-full min-w-0 bg-transparent text-center text-xs font-medium text-foreground tabular-nums outline-none"
        />
        <BaseNumberField.Increment
          aria-label={`增加${label ?? "数值"}`}
          className="inline-flex h-full w-8 shrink-0 cursor-pointer items-center justify-center text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:pointer-events-none disabled:opacity-40"
        >
          <Plus className="size-3.5" />
        </BaseNumberField.Increment>
      </BaseNumberField.Group>
    </BaseNumberField.Root>
  );
}

export function Progress({
  value,
  className,
  variant,
  ...props
}: ComponentProps<typeof ShadcnProgress> & { variant?: string }) {
  return (
    <ShadcnProgress
      {...props}
      value={value}
      className={cn("w-full", className)}
    />
  );
}

export const Collapsible = ShadcnCollapsible;
export const CollapsibleContent = ShadcnCollapsibleContent;

export function CollapsibleTrigger({
  asChild,
  children,
  ...props
}: ComponentProps<typeof ShadcnCollapsibleTrigger> & { asChild?: boolean }) {
  const child = asChild ? Children.only(children) : null;
  return (
    <ShadcnCollapsibleTrigger
      {...props}
      {...(isValidElement(child)
        ? {
            render: child as ReactElement,
            nativeButton: nativeButtonFor(child),
          }
        : {})}
    >
      {isValidElement<{ children?: ReactNode }>(child)
        ? child.props.children
        : children}
    </ShadcnCollapsibleTrigger>
  );
}
