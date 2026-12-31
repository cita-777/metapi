import type { ComponentProps, ReactElement, ReactNode } from "react";
import { AlertDialog as AlertDialogPrimitive } from "@animate-ui/react/primitives/base-ui/alert-dialog";
import { Popover as PopoverPrimitive } from "@animate-ui/react/primitives/base-ui/popover";
import { DropdownMenuTrigger as MenuTrigger } from "./dropdown-menu";
import {
  PopoverContent,
  PopoverDescription,
  PopoverTitle,
  PopoverTrigger as BasePopoverTrigger,
} from "./popover";
import { TooltipTrigger as BaseTooltipTrigger } from "./tooltip";
import { Button } from "./button";
import { cn } from "@/lib/utils";

export {
  AlertDialog, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle,
} from "./alert-dialog";
export { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "./dialog";
export {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel,
  DropdownMenuRadioGroup, DropdownMenuRadioItem, DropdownMenuSeparator,
} from "./dropdown-menu";
export { Popover, PopoverContent, PopoverTitle } from "./popover";
export { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "./sheet";
export { Tooltip, TooltipContent, TooltipProvider } from "./tooltip";

type TriggerChild = ReactElement<{ children?: ReactNode; asChild?: boolean }>;
type TriggerProps<Props> = Omit<Props, "children" | "render" | "nativeButton"> & { children: TriggerChild };

function triggerProps(child: TriggerChild) {
  return {
    render: child,
    nativeButton: child.type === "button" || (child.type === Button && !child.props.asChild),
    children: child.props.children,
  };
}

export function PopoverTrigger({ children, ...props }: TriggerProps<ComponentProps<typeof BasePopoverTrigger>>) {
  return <BasePopoverTrigger {...props} {...triggerProps(children)} />;
}

export function DropdownMenuTrigger({ children, ...props }: TriggerProps<ComponentProps<typeof MenuTrigger>>) {
  return <MenuTrigger {...props} {...triggerProps(children)} />;
}

export function TooltipTrigger({ children, ...props }: TriggerProps<ComponentProps<typeof BaseTooltipTrigger>>) {
  return (
    <BaseTooltipTrigger {...props} render={children}>
      {children.props.children}
    </BaseTooltipTrigger>
  );
}

export function DialogBody({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      className={cn("my-2 max-h-[65dvh] overflow-auto", className)}
      {...props}
    />
  );
}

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

export function ConfirmationPopoverContent({
  title,
  description,
  confirmLabel = "确认",
  cancelLabel = "取消",
  onConfirm,
  onCancel,
  variant = "destructive",
  ...props
}: Omit<ComponentProps<typeof PopoverContent>, "title"> & {
  title: ReactNode;
  description?: ReactNode;
  confirmLabel?: ReactNode;
  cancelLabel?: ReactNode;
  variant?: "default" | "destructive";
  onConfirm?: () => void;
  onCancel?: () => void;
}) {
  return (
    <PopoverContent {...props}>
      <PopoverTitle className="text-control font-semibold">
        {title}
      </PopoverTitle>
      {description && (
        <PopoverDescription className="text-xs leading-relaxed">
          {description}
        </PopoverDescription>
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
    </PopoverContent>
  );
}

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
