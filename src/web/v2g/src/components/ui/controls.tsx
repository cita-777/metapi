import {
  Children,
  isValidElement,
  useRef,
  type ComponentProps,
  type ReactNode,
} from "react";
import { Search, X } from "lucide-react";
import { Checkbox as ShadcnCheckbox } from "./checkbox";
import { Input as ShadcnInput } from "./input";
import {
  Select as ShadcnSelect,
  SelectContent as ShadcnSelectContent,
  SelectItem,
} from "./select";
import { Tabs, TabsList, TabsTrigger } from "./tabs";
import { cn } from "@/lib/utils";

export { Collapsible, CollapsibleContent, CollapsibleTrigger } from "./collapsible";
export { SelectItem, SelectTrigger, SelectValue } from "./select";
export { Switch } from "./switch";
export { Tabs, TabsContent, TabsList, TabsTrigger } from "./tabs";

export function Input({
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
  className,
  onKeyDown,
  ref,
  ...props
}: Omit<ComponentProps<"input">, "onChange" | "size"> & {
  onValueChange?: (v: string) => void;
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
        onKeyDown={(event) => {
          onKeyDown?.(event);
          if (event.nativeEvent.isComposing) return;
          // 边输边筛，回车不用提交外层表单。
          if (event.key === "Enter") event.preventDefault();
          // 先清空搜索，再按一次才关闭外层抽屉。
          if (event.key === "Escape" && value) {
            event.preventDefault();
            event.stopPropagation();
            onValueChange?.("");
          }
        }}
        // 浏览器自带的清除按钮不要，下面有自己的。
        className="w-full rounded-full pl-8.5 pr-8 [&::-webkit-search-cancel-button]:appearance-none"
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
      if (node.type === SelectItem && node.props.value !== undefined) {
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

export function SegmentedControl({
  children,
  onValueChange,
  className,
  "aria-label": label,
  ...props
}: Omit<ComponentProps<typeof Tabs>, "onValueChange" | "className"> & {
  onValueChange?: (v: string) => void;
  className?: string;
}) {
  return (
    <Tabs
      {...props}
      className={cn("w-fit min-w-0", className)}
      onValueChange={(v) => onValueChange?.(String(v))}
    >
      <TabsList
        aria-label={label}
        className="w-full rounded-full h-9"
      >
        {children}
      </TabsList>
    </Tabs>
  );
}

export function SegmentedControlItem({
  className,
  ...props
}: ComponentProps<typeof TabsTrigger>) {
  return (
    <TabsTrigger
      {...props}
      className={cn("px-3.5 text-control", className)}
    />
  );
}
