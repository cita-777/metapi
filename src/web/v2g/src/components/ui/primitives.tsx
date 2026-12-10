import { useMemo, type ComponentProps, type ReactNode } from "react";
import { CapacityBars } from "@/components/liquid-charts/liquid/charts/kpi";
import { usePageTheme } from "@/components/liquid-charts/liquid/core/page-theme";
import { CreditHost } from "@/components/liquid-charts/liquid/credit";
import { Badge as ShadcnBadge } from "./badge";
import {
  Card as ShadcnCard,
  CardContent,
  CardHeader,
  CardTitle,
} from "./card";
import {
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
} from "./empty";
import { Kbd } from "./kbd";
import { Label } from "./label";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "./table";
import { Textarea } from "./textarea";
import { cn } from "@/lib/utils";
import { buildLiquidChartConfig, useCorbelPalette } from "@/state/theme";

export {
  CardContent,
  CardHeader,
  CardTitle,
  Empty,
  EmptyDescription,
  EmptyHeader,
  EmptyTitle,
  Kbd,
  Label,
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
  Textarea,
};

type BadgeVariant = NonNullable<ComponentProps<typeof ShadcnBadge>["variant"]>;

export function Badge({
  variant = "secondary",
  ...props
}: Omit<ComponentProps<typeof ShadcnBadge>, "variant"> & { variant?: string }) {
  const mapped: BadgeVariant =
    variant === "default" ||
    variant === "secondary" ||
    variant === "tinted" ||
    variant === "success" ||
    variant === "warning" ||
    variant === "destructive" ||
    variant === "outline" ||
    variant === "ghost" ||
    variant === "link"
      ? variant
      : "secondary";
  return <ShadcnBadge variant={mapped} {...props} />;
}

export function Card({
  material,
  elevation,
  tint,
  intensity,
  size,
  ...props
}: Omit<ComponentProps<typeof ShadcnCard>, "size"> & {
  material?: string;
  size?: string;
  elevation?: string;
  tint?: string;
  intensity?: string;
}) {
  return (
    <ShadcnCard
      size={size === "sm" ? "sm" : "default"}
      {...props}
    />
  );
}

export function GroupedList({
  className,
  ...props
}: ComponentProps<"section">) {
  return <section className={cn("space-y-2", className)} {...props} />;
}
export function GroupedListHeader({
  className,
  ...props
}: ComponentProps<"h3">) {
  return (
    <h3
      className={cn(
        "px-1 text-xs font-semibold text-[var(--cb-faint)]",
        className,
      )}
      {...props}
    />
  );
}
export function GroupedListContent({
  className,
  ...props
}: ComponentProps<"div">) {
  return (
    <div
      className={cn(
        "divide-y divide-[var(--cb-line)] rounded-xl border border-[var(--cb-line)] bg-[var(--cb-surface-2)]",
        className,
      )}
      {...props}
    />
  );
}
export function GroupedListItem({
  className,
  ...props
}: ComponentProps<"div">) {
  return (
    <div
      className={cn("flex items-center gap-3 px-4 py-3", className)}
      {...props}
    />
  );
}
export function GroupedListTitle({
  className,
  ...props
}: ComponentProps<"span">) {
  return (
    <span
      className={cn(
        "min-w-0 flex-1 text-sm font-medium text-[var(--cb-text)]",
        className,
      )}
      {...props}
    />
  );
}
export function GroupedListValue({
  className,
  ...props
}: ComponentProps<"span">) {
  return (
    <span
      className={cn("text-sm text-[var(--cb-muted)] tabular-nums", className)}
      {...props}
    />
  );
}
export function GroupedListDescription({
  className,
  ...props
}: ComponentProps<"span">) {
  return (
    <span
      className={cn("block text-xs text-[var(--cb-faint)]", className)}
      {...props}
    />
  );
}

export function BarList({
  data,
  max,
  valueFormat,
  className,
}: {
  data: { name: ReactNode; value: number; key?: string; icon?: ReactNode; translate?: boolean }[];
  max?: number;
  valueFormat?: (v: number) => ReactNode;
  className?: string;
}) {
  const theme = usePageTheme();
  const palette = useCorbelPalette();
  const limit = max ?? Math.max(1, ...data.map((x) => x.value));
  const items = useMemo(
    () =>
      data.map((item, i) => ({
        key: item.key ?? `bar-${i}`,
        label:
          typeof item.name === "string" || typeof item.name === "number"
            ? String(item.name)
            : `项目 ${i + 1}`,
        value: item.value,
        max: limit,
        translate: item.translate,
        note: valueFormat ? valueFormat(item.value) : undefined,
      })),
    [data, limit, valueFormat],
  );
  const config = useMemo(
    () =>
      buildLiquidChartConfig(
        palette,
        items.map((item, idx) => ({
          key: item.key,
          label: item.label,
          colorIndex: idx,
        })),
      ),
    [palette, items],
  );

  if (items.length === 0) return null;

  return (
    <CreditHost>
      <div className={cn("min-w-0", className)}>
        <CapacityBars
          data={items}
          config={config}
          theme={theme}
          density="tile"
          format={{ kind: "number", decimals: 0 }}
          label="通道权重与命中占比分布"
        />
      </div>
    </CreditHost>
  );
}
