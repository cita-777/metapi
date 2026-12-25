import type { ComponentProps } from "react";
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

