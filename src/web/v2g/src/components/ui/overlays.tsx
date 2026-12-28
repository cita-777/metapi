import {
  Children,
  isValidElement,
  type ComponentProps,
  type ReactElement,
  type ReactNode,
} from "react";
import { AlertDialog as AlertDialogPrimitive } from "@animate-ui/react/primitives/base-ui/alert-dialog";
import { Popover as PopoverPrimitive } from "@animate-ui/react/primitives/base-ui/popover";
import {
  AlertDialog as ShadcnAlertDialog,
  AlertDialogContent as ShadcnAlertDialogContent,
  AlertDialogDescription as ShadcnAlertDialogDescription,
  AlertDialogFooter as ShadcnAlertDialogFooter,
  AlertDialogHeader as ShadcnAlertDialogHeader,
  AlertDialogTitle as ShadcnAlertDialogTitle,
} from "./alert-dialog";
import {
  Dialog as ShadcnDialog,
  DialogContent as ShadcnDialogContent,
  DialogDescription as ShadcnDialogDescription,
  DialogFooter as ShadcnDialogFooter,
  DialogHeader as ShadcnDialogHeader,
  DialogTitle as ShadcnDialogTitle,
} from "./dialog";
import { Drawer as ShadcnDrawer } from "./drawer";
import {
  DropdownMenu as ShadcnDropdownMenu,
  DropdownMenuContent as ShadcnDropdownMenuContent,
  DropdownMenuItem as ShadcnDropdownMenuItem,
  DropdownMenuLabel as ShadcnDropdownMenuLabel,
  DropdownMenuRadioGroup as ShadcnDropdownMenuRadioGroup,
  DropdownMenuRadioItem as ShadcnDropdownMenuRadioItem,
  DropdownMenuSeparator as ShadcnDropdownMenuSeparator,
  DropdownMenuTrigger as ShadcnDropdownMenuTrigger,
} from "./dropdown-menu";
import {
  Popover as ShadcnPopover,
  PopoverContent as ShadcnPopoverContent,
  PopoverDescription as ShadcnPopoverDescription,
  PopoverTitle as ShadcnPopoverTitle,
  PopoverTrigger as ShadcnPopoverTrigger,
} from "./popover";
import {
  Sheet as ShadcnSheet,
  SheetContent as ShadcnSheetContent,
  SheetDescription as ShadcnSheetDescription,
  SheetFooter as ShadcnSheetFooter,
  SheetHeader as ShadcnSheetHeader,
  SheetTitle as ShadcnSheetTitle,
} from "./sheet";
import {
  Tooltip as ShadcnTooltip,
  TooltipContent as ShadcnTooltipContent,
  TooltipProvider as ShadcnTooltipProvider,
  TooltipTrigger as ShadcnTooltipTrigger,
} from "./tooltip";
import { Button, nativeButtonFor } from "./button";
import { cn } from "@/lib/utils";

function childRender(asChild: boolean | undefined, children: ReactNode) {
  const child = asChild ? Children.only(children) : null;
  return isValidElement(child)
    ? {
        render: child as ReactElement,
        nativeButton: nativeButtonFor(child),
        children: isValidElement<{ children?: ReactNode }>(child)
          ? child.props.children
          : undefined,
      }
    : { render: undefined, children };
}

export const Dialog = ShadcnDialog;
export const DialogTitle = ShadcnDialogTitle;
export const DialogDescription = ShadcnDialogDescription;
export const DialogContent = ShadcnDialogContent;
export const DialogHeader = ShadcnDialogHeader;
export const DialogFooter = ShadcnDialogFooter;

export function DialogBody({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      className={cn("my-2 max-h-[65dvh] overflow-auto", className)}
      {...props}
    />
  );
}

export type DrawerSide = "bottom" | "top" | "left" | "right";
export const Drawer = ShadcnDrawer;
export const Sheet = ShadcnSheet;
export const SheetTitle = ShadcnSheetTitle;
export const SheetDescription = ShadcnSheetDescription;
export const SheetContent = ShadcnSheetContent;
export const SheetHeader = ShadcnSheetHeader;
export const SheetFooter = ShadcnSheetFooter;

export function SheetBody({
  className,
  ...props
}: ComponentProps<"div">) {
  return (
    <div
      className={cn(
        "min-h-0 flex-1 overflow-y-auto overscroll-contain px-7 pt-3 pb-7 max-sm:px-5",
        className,
      )}
      {...props}
    />
  );
}

export const Popover = ShadcnPopover;
export function PopoverTrigger({
  asChild,
  children,
  ...props
}: ComponentProps<typeof ShadcnPopoverTrigger> & { asChild?: boolean }) {
  return (
    <ShadcnPopoverTrigger {...props} {...childRender(asChild, children)} />
  );
}
export const PopoverContent = ShadcnPopoverContent;
export const PopoverTitle = ShadcnPopoverTitle;

export const Tooltip = ShadcnTooltip;
export const TooltipProvider = ShadcnTooltipProvider;
export function TooltipTrigger({
  asChild,
  children,
  ...props
}: ComponentProps<typeof ShadcnTooltipTrigger> & { asChild?: boolean }) {
  // 提示的触发元素不一定是按钮，不认 nativeButton。
  const { render, children: content } = childRender(asChild, children);
  return (
    <ShadcnTooltipTrigger {...props} render={render}>
      {content}
    </ShadcnTooltipTrigger>
  );
}
export const TooltipContent = ShadcnTooltipContent;

export const ConfirmationPopover = ShadcnPopover;
export const ConfirmationPopoverTrigger = PopoverTrigger;
export function ConfirmationPopoverContent({
  title,
  description,
  confirmLabel = "确认",
  cancelLabel = "取消",
  onConfirm,
  onCancel,
  variant = "destructive",
  ...props
}: Omit<ComponentProps<typeof ShadcnPopoverContent>, "title"> & {
  title: ReactNode;
  description?: ReactNode;
  confirmLabel?: ReactNode;
  cancelLabel?: ReactNode;
  variant?: "default" | "destructive";
  onConfirm?: () => void;
  onCancel?: () => void;
}) {
  return (
    <ShadcnPopoverContent {...props}>
      <ShadcnPopoverTitle className="text-control font-semibold">
        {title}
      </ShadcnPopoverTitle>
      {description && (
        <ShadcnPopoverDescription className="text-xs leading-relaxed">
          {description}
        </ShadcnPopoverDescription>
      )}
      <div className="mt-2 flex justify-end gap-2">
        <PopoverPrimitive.Close
          render={<Button variant="secondary" size="sm" />}
          onClick={onCancel}
        >
          {cancelLabel}
        </PopoverPrimitive.Close>
        <PopoverPrimitive.Close
          render={<Button variant={variant} size="sm" />}
          onClick={onConfirm}
        >
          {confirmLabel}
        </PopoverPrimitive.Close>
      </div>
    </ShadcnPopoverContent>
  );
}

export const AlertDialog = ShadcnAlertDialog;
export const AlertDialogTitle = ShadcnAlertDialogTitle;
export const AlertDialogDescription = ShadcnAlertDialogDescription;
export const AlertDialogHeader = ShadcnAlertDialogHeader;
export const AlertDialogFooter = ShadcnAlertDialogFooter;
export const AlertDialogContent = ShadcnAlertDialogContent;

export function AlertDialogCancel({
  size = "sm",
  variant = "secondary",
  ...props
}: ComponentProps<typeof AlertDialogPrimitive.Close> & {
  size?: ComponentProps<typeof Button>["size"];
  variant?: ComponentProps<typeof Button>["variant"];
}) {
  return (
    <AlertDialogPrimitive.Close
      {...props}
      render={<Button variant={variant} size={size} />}
    />
  );
}

export function AlertDialogAction({
  size = "sm",
  variant = "destructive",
  ...props
}: ComponentProps<typeof AlertDialogPrimitive.Close> & {
  size?: ComponentProps<typeof Button>["size"];
  variant?: ComponentProps<typeof Button>["variant"];
}) {
  return (
    <AlertDialogPrimitive.Close
      {...props}
      render={<Button variant={variant} size={size} />}
    />
  );
}

export const DropdownMenu = ShadcnDropdownMenu;
export const DropdownMenuSeparator = ShadcnDropdownMenuSeparator;
export const DropdownMenuContent = ShadcnDropdownMenuContent;
export const DropdownMenuLabel = ShadcnDropdownMenuLabel;
export const DropdownMenuRadioGroup = ShadcnDropdownMenuRadioGroup;
export const DropdownMenuRadioItem = ShadcnDropdownMenuRadioItem;

export function DropdownMenuTrigger({
  asChild,
  children,
  ...props
}: ComponentProps<typeof ShadcnDropdownMenuTrigger> & { asChild?: boolean }) {
  return (
    <ShadcnDropdownMenuTrigger {...props} {...childRender(asChild, children)} />
  );
}

export function DropdownMenuItem({
  onSelect,
  variant = "default",
  ...props
}: Omit<ComponentProps<typeof ShadcnDropdownMenuItem>, "onSelect" | "variant"> & {
  onSelect?: () => void;
  variant?: "default" | "destructive";
}) {
  return (
    <ShadcnDropdownMenuItem
      {...props}
      variant={variant}
      onClick={(e) => {
        props.onClick?.(e);
        onSelect?.();
      }}
    />
  );
}
