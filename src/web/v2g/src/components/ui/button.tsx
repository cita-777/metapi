import {
  Children,
  cloneElement,
  isValidElement,
  type ReactElement,
  type ReactNode,
} from "react";
import { Button as ButtonPrimitive } from "@base-ui/react/button";
import { mergeProps } from "@base-ui/react/merge-props";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "group/button inline-flex shrink-0 cursor-pointer items-center justify-center rounded-full border border-transparent bg-clip-padding text-sm font-semibold whitespace-nowrap transition-all outline-none select-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/40 active:scale-[0.98] disabled:pointer-events-none disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40 [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
  {
    variants: {
      variant: {
        default: "bg-primary text-primary-foreground hover:bg-primary/85",
        prominent: "bg-primary text-primary-foreground hover:bg-primary/85",
        outline:
          "border-border bg-card text-foreground hover:bg-muted hover:text-foreground aria-expanded:bg-muted aria-expanded:text-foreground dark:border-input dark:bg-input/30 dark:hover:bg-input/50",
        secondary:
          "border-border/80 bg-card text-foreground shadow-[0_1px_2px_rgba(0,0,0,0.04)] hover:bg-muted aria-expanded:bg-muted dark:border-input dark:bg-input/30 dark:hover:bg-input/50",
        tinted:
          "bg-secondary text-secondary-foreground hover:bg-[color-mix(in_oklch,var(--secondary),var(--foreground)_6%)] aria-expanded:bg-secondary",
        ghost:
          "text-foreground hover:bg-muted hover:text-foreground aria-expanded:bg-muted aria-expanded:text-foreground dark:hover:bg-muted/50",
        destructive:
          "bg-destructive text-destructive-foreground hover:bg-destructive/90 focus-visible:border-destructive/40 focus-visible:ring-destructive/20",
        link: "text-primary underline-offset-4 hover:underline",
      },
      size: {
        default: "h-10 gap-2 px-4.5 text-sm",
        xs: "h-8 gap-1.5 px-3 text-xs [&_svg:not([class*='size-'])]:size-3.5",
        sm: "h-9 gap-1.5 px-4 text-control [&_svg:not([class*='size-'])]:size-3.5",
        lg: "h-11 gap-2 px-5.5 text-sm",
        icon: "size-10",
        "icon-xs": "size-8 [&_svg:not([class*='size-'])]:size-3.5",
        "icon-sm": "size-9 [&_svg:not([class*='size-'])]:size-4",
        "icon-lg": "size-11",
      },
    },
    defaultVariants: {
      variant: "default",
      size: "default",
    },
  },
);

type ButtonProps = Omit<ButtonPrimitive.Props, "className"> &
  VariantProps<typeof buttonVariants> & {
    className?: string;
    asChild?: boolean;
    loading?: boolean;
  };

/** 样子是按钮、实际会跳转的元素。 */
function isLink(child: unknown): child is ReactElement<Record<string, unknown>> {
  if (!isValidElement<Record<string, unknown>>(child)) return false;
  return child.type === "a" || "to" in child.props || "href" in child.props;
}

function Button({
  className,
  variant = "default",
  size = "default",
  asChild,
  loading,
  children,
  type = "button",
  ...props
}: ButtonProps) {
  const child = asChild ? Children.only(children) : null;
  const isChildElement = isValidElement(child);
  // ButtonPrimitive 会给链接加上按钮角色，读屏听不出会跳转，所以链接只套样式。
  if (isLink(child))
    return cloneElement(
      child,
      mergeProps<"a">(
        { ...props, className: cn(buttonVariants({ variant, size, className })) } as React.ComponentProps<"a">,
        child.props,
        { "data-slot": "button" } as React.ComponentProps<"a">,
      ),
    );
  return (
    <ButtonPrimitive
      data-slot="button"
      {...props}
      type={isChildElement ? undefined : type}
      {...(isChildElement
        ? { render: child as ReactElement, nativeButton: false }
        : {})}
      disabled={props.disabled || loading}
      aria-busy={loading || undefined}
      className={cn(buttonVariants({ variant, size, className }))}
    >
      {isValidElement<{ children?: ReactNode }>(child)
        ? child.props.children
        : children}
    </ButtonPrimitive>
  );
}

export function nativeButtonFor(child: unknown): boolean {
  if (!isValidElement<{ asChild?: boolean }>(child)) return true;
  if (child.type === "button") return true;
  if (child.type === Button) return !child.props.asChild;
  return false;
}

export { Button, buttonVariants };
