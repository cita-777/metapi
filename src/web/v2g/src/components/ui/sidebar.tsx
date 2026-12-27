import {
  createContext,
  useContext,
  useState,
  useSyncExternalStore,
  type ComponentProps,
} from "react";
import { motion } from "motion/react";
import { PanelLeft } from "lucide-react";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from "./overlays";
import { Button } from "./button";
import { cn } from "@/lib/utils";

const query = "(max-width: 767px)";
const subscribe = (cb: () => void) => {
  const m = matchMedia(query);
  m.addEventListener("change", cb);
  return () => m.removeEventListener("change", cb);
};

const EASE = "ease-[cubic-bezier(0.16,1,0.3,1)]";

const SidebarContext = createContext<{
  open: boolean;
  isNarrow: boolean;
  mobileOpen: boolean;
  setMobileOpen: (v: boolean) => void;
  toggle: () => void;
} | null>(null);

export function useSidebar() {
  const value = useContext(SidebarContext);
  if (!value) throw new Error("缺少 SidebarProvider");
  return value;
}

export function SidebarProvider({
  children,
  style,
  defaultOpen = true,
  onOpenChange,
  ...props
}: ComponentProps<"div"> & {
  defaultOpen?: boolean;
  /** 用户自己展开或收起时调用。 */
  onOpenChange?: (open: boolean) => void;
}) {
  const [open, setOpen] = useState(defaultOpen);
  const [mobileOpen, setMobileOpen] = useState(false);
  const isNarrow = useSyncExternalStore(
    subscribe,
    () => matchMedia(query).matches,
    () => false,
  );
  return (
    <SidebarContext.Provider
      value={{
        open,
        isNarrow,
        mobileOpen,
        setMobileOpen,
        toggle: () => {
          if (isNarrow) setMobileOpen(!mobileOpen);
          else {
            setOpen(!open);
            onOpenChange?.(!open);
          }
        },
      }}
    >
      <div {...props} className="relative flex min-h-svh w-full" style={style}>
        {children}
      </div>
    </SidebarContext.Provider>
  );
}

/**
 * 导航直接放在画布上。收起后剩下一条图标栏：图标都在原来的位置，只有右边的文字收走。
 * 里面的文字用 SidebarText，收起时变淡，读屏仍然念得到。
 */
export function Sidebar({
  children,
  className,
  "aria-label": ariaLabel,
}: ComponentProps<"aside">) {
  const { open, isNarrow, mobileOpen, setMobileOpen } = useSidebar();
  if (isNarrow) {
    return (
      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent
          side="left"
          closeLabel="关闭主导航"
          className="w-68"
        >
          <SheetTitle className="sr-only">主导航</SheetTitle>
          <SheetDescription className="sr-only">选择管理工作区</SheetDescription>
          <aside
            aria-label={ariaLabel}
            className="group/sidebar flex h-full min-h-0 flex-col"
          >
            {children}
          </aside>
        </SheetContent>
      </Sheet>
    );
  }
  return (
    <aside
      aria-label={ariaLabel}
      data-rail={!open || undefined}
      className={cn(
        "group/sidebar fixed inset-y-0 left-0 z-40 flex flex-col overflow-hidden text-[var(--cb-text)] transition-[width] duration-400",
        EASE,
        open ? "w-[var(--sidebar-width)]" : "w-[var(--sidebar-rail)]",
        className,
      )}
    >
      {children}
    </aside>
  );
}

/** 收起时变淡的文字。 */
export function SidebarText({ className, ...props }: ComponentProps<"span">) {
  return (
    <span
      className={cn(
        "min-w-0 truncate transition-opacity duration-200 group-data-rail/sidebar:opacity-0",
        className,
      )}
      {...props}
    />
  );
}

export function SidebarInset({ className, ...props }: ComponentProps<"main">) {
  const { open, isNarrow } = useSidebar();
  return (
    <main
      {...props}
      className={cn(
        "relative min-w-0 flex-1 transition-[padding] duration-400",
        EASE,
        className,
      )}
      style={{
        paddingInlineStart: isNarrow
          ? "0px"
          : open
            ? "var(--sidebar-width)"
            : "var(--sidebar-rail)",
      }}
    />
  );
}

export function SidebarTrigger(props: ComponentProps<typeof Button>) {
  const { toggle, open, isNarrow, mobileOpen } = useSidebar();
  return (
    <Button
      variant="ghost"
      size="icon-xs"
      aria-expanded={isNarrow ? mobileOpen : open}
      onClick={toggle}
      {...props}
      className={cn("aria-expanded:bg-transparent", props.className)}
    >
      <PanelLeft />
    </Button>
  );
}

export function SidebarHeader({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      className={cn("flex shrink-0 items-center gap-3", className)}
      {...props}
    />
  );
}

export function SidebarContent({ className, ...props }: ComponentProps<"nav">) {
  return (
    <nav
      className={cn(
        "min-h-0 flex-1 overflow-x-hidden overflow-y-auto px-3 pb-6 [mask-image:linear-gradient(to_bottom,black_calc(100%-1.5rem),transparent)] [scrollbar-width:none]",
        className,
      )}
      {...props}
    />
  );
}

export function SidebarFooter({ className, ...props }: ComponentProps<"div">) {
  return <div className={cn("mt-auto shrink-0", className)} {...props} />;
}

/** 分组名。收起以后换成一小段横线，下面的图标不上下跳。 */
export function SidebarGroupLabel({
  className,
  children,
  ...props
}: ComponentProps<"div">) {
  return (
    <div
      className={cn(
        "relative flex h-9 items-end overflow-hidden px-3 pb-1.5 text-xs text-[var(--cb-faint)]",
        "after:absolute after:bottom-3 after:left-3 after:h-px after:w-4 after:bg-[var(--cb-line-2)] after:opacity-0 after:transition-opacity after:duration-200 group-data-rail/sidebar:after:opacity-100",
        className,
      )}
      {...props}
    >
      <SidebarText>{children}</SidebarText>
    </div>
  );
}

export function SidebarMenu({ className, ...props }: ComponentProps<"ul">) {
  return <ul className={cn("space-y-0.5 md:space-y-px", className)} {...props} />;
}

export function SidebarMenuItem(props: ComponentProps<"li">) {
  return <li {...props} />;
}

export function SidebarMenuButton({
  isActive,
  children,
  ...props
}: ComponentProps<"span"> & { isActive?: boolean }) {
  return (
    <span
      {...props}
      className={cn(
        "relative flex h-10 w-full items-center rounded-full px-3 text-control transition-colors duration-200 md:h-8",
        isActive
          ? "font-semibold text-[var(--cb-text)]"
          : "text-[var(--cb-muted)] hover:text-[var(--cb-text)]",
      )}
    >
      {isActive && (
        <motion.span
          layoutId="metapi-sidebar-active-pill"
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-[var(--cb-surface)] shadow-[inset_0_0_0_1px_var(--cb-line)]"
          style={{ borderRadius: 999 }}
          transition={{ type: "spring", stiffness: 420, damping: 36, mass: 0.7 }}
        />
      )}
      <span className="relative z-[1] flex min-w-0 flex-1 items-center gap-3 [&_svg]:size-4 [&_svg]:shrink-0">
        {children}
      </span>
    </span>
  );
}
