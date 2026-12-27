"use client"

import * as React from "react"
import { Dialog as SheetPrimitive } from "@animate-ui/react/primitives/base-ui/dialog"
import { cn } from "@/lib/utils"

import { Button } from "@/components/ui/button"
import { usePopupFocus } from "@/components/ui/use-popup-focus"
import { XIcon } from "lucide-react"

function Sheet({ ...props }: SheetPrimitive.Root.Props) {
  return <SheetPrimitive.Root data-slot="sheet" {...props} />
}

function SheetTrigger({ ...props }: SheetPrimitive.Trigger.Props) {
  return <SheetPrimitive.Trigger data-slot="sheet-trigger" {...props} />
}

function SheetClose({ ...props }: SheetPrimitive.Close.Props) {
  return <SheetPrimitive.Close data-slot="sheet-close" {...props} />
}

function SheetPortal({ ...props }: SheetPrimitive.Portal.Props) {
  return <SheetPrimitive.Portal data-slot="sheet-portal" {...props} />
}

function SheetOverlay({ className, ...props }: SheetPrimitive.Backdrop.Props) {
  return (
    <SheetPrimitive.Backdrop
      data-slot="sheet-overlay"
      className={cn(
        "fixed inset-0 z-200 bg-black/30",
        className
      )}
      {...props}
    />
  )
}

const AT_ONCE = { duration: 0 }
const OVERLAY_EXIT = { duration: 0.4, ease: [0.215, 0.61, 0.355, 1] as const }
/** 和页面让位的节奏一致，面板像是把页面推开的。 */
const DOCK = { duration: 0.4, ease: [0.16, 1, 0.3, 1] as const }

function SheetContent({
  className,
  children,
  side = "right",
  showCloseButton = true,
  closeLabel = "关闭",
  replacing = false,
  dockedWidth = null,
  onShieldPress,
  shieldDim = false,
  actions,
  style,
  ...props
}: Omit<SheetPrimitive.Popup.Props, "style"> & {
  side?: "top" | "right" | "bottom" | "left"
  showCloseButton?: boolean
  closeLabel?: string
  /** 接替原处的另一个面板：面板和遮罩从第一帧就在，只有内容淡入。退场照常。 */
  replacing?: boolean
  /** 停在页面旁边时的宽度：没有遮罩，页面照常能用。为 null 时盖在页面上。 */
  dockedWidth?: string | null
  /** 停在旁边、又不能随便离开时，点到页面上先交给它。 */
  onShieldPress?: (event: React.MouseEvent) => void
  /** 正在等用户决定去留，页面暗一点，目光落到面板上。 */
  shieldDim?: boolean
  /** 放在右上角关闭按钮左边的按钮。 */
  actions?: React.ReactNode
  style?: React.CSSProperties
}) {
  const docked = dockedWidth !== null
  const focus = usePopupFocus(docked)
  return (
    <SheetPortal>
      {!docked && <SheetOverlay {...(replacing && { transition: AT_ONCE, exitTransition: OVERLAY_EXIT })} />}
      {docked && onShieldPress && (
        <div
          aria-hidden="true"
          data-dim={shieldDim || undefined}
          className="fixed inset-0 z-50 transition-colors duration-200 data-dim:bg-black/20 dark:data-dim:bg-black/45"
          onClick={onShieldPress}
        />
      )}
      <SheetPrimitive.Popup
        data-slot="sheet-content"
        data-workbench-modal={!docked || onShieldPress ? "" : undefined}
        data-dock-panel={docked ? "" : undefined}
        data-side={side}
        {...focus}
        transition={replacing ? AT_ONCE : docked ? DOCK : undefined}
        exitTransition={docked ? DOCK : undefined}
        style={docked ? { ...style, width: dockedWidth } : style}
        className={cn(
          replacing && "cb-swap",
          docked
            ? "z-60 bg-[var(--cb-surface)] shadow-[inset_0_0_0_1px_var(--cb-line),var(--cb-shadow)] transition-[width] duration-400 ease-[cubic-bezier(0.16,1,0.3,1)]"
            : "z-201 bg-popover shadow-[var(--cb-shadow-pop)] ring-1 ring-foreground/8",
          "fixed flex flex-col overflow-hidden bg-clip-padding text-sm text-popover-foreground outline-none data-[side=bottom]:inset-x-0 data-[side=bottom]:bottom-0 data-[side=bottom]:h-auto data-[side=bottom]:rounded-t-[22px] data-[side=left]:inset-y-2.5 data-[side=left]:left-2.5 data-[side=left]:h-[calc(100%-1.25rem)] data-[side=left]:w-[min(20rem,calc(100vw-1.25rem))] data-[side=left]:rounded-[22px] data-[side=right]:inset-y-2.5 data-[side=right]:right-2.5 data-[side=right]:h-[calc(100%-1.25rem)] data-[side=right]:w-[min(44rem,calc(100vw-1.25rem))] data-[side=right]:rounded-[22px] data-[side=top]:inset-x-0 data-[side=top]:top-0 data-[side=top]:h-auto data-[side=top]:rounded-b-[22px]",
          docked && "data-[side=right]:top-[calc(var(--cb-strip,0px)+0.625rem)] data-[side=right]:bottom-2.5 data-[side=right]:h-auto",
          className
        )}
        {...props}
      >
        {children}
        {(actions || showCloseButton) && (
          <div data-still className="absolute top-5 right-5 flex items-center gap-0.5">
            {actions}
            {showCloseButton && (
              <SheetPrimitive.Close
                data-slot="sheet-close"
                aria-label={closeLabel}
                render={<Button variant="ghost" size="icon-sm" />}
              >
                <XIcon />
                <span className="sr-only">{closeLabel}</span>
              </SheetPrimitive.Close>
            )}
          </div>
        )}
      </SheetPrimitive.Popup>
    </SheetPortal>
  )
}

function SheetHeader({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="sheet-header"
      className={cn(
        "flex shrink-0 flex-col gap-1.5 px-7 pt-6 pr-16 pb-3 max-sm:px-5 max-sm:pr-16",
        className
      )}
      {...props}
    />
  )
}

function SheetFooter({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="sheet-footer"
      className={cn(
        "mt-auto flex shrink-0 items-center gap-2 border-t border-[var(--cb-line)] px-7 py-4 max-sm:px-5",
        className
      )}
      {...props}
    />
  )
}

function SheetTitle({ className, ...props }: SheetPrimitive.Title.Props) {
  return (
    <SheetPrimitive.Title
      data-slot="sheet-title"
      className={cn(
        "line-clamp-2 text-xl leading-snug font-semibold tracking-[-0.02em] [overflow-wrap:anywhere] text-foreground",
        className
      )}
      {...props}
    />
  )
}

function SheetDescription({
  className,
  ...props
}: SheetPrimitive.Description.Props) {
  return (
    <SheetPrimitive.Description
      data-slot="sheet-description"
      className={cn("text-sm text-muted-foreground", className)}
      {...props}
    />
  )
}

export {
  Sheet,
  SheetTrigger,
  SheetClose,
  SheetContent,
  SheetHeader,
  SheetFooter,
  SheetTitle,
  SheetDescription,
}
