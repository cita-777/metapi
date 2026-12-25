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

const SIDEBAR_EASE: [number, number, number, number] = [0.16, 1, 0.3, 1];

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
  ...props
}: ComponentProps<"div">) {
  const [open, setOpen] = useState(true);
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
        toggle: () => (isNarrow ? setMobileOpen(!mobileOpen) : setOpen(!open)),
      }}
    >
      <div {...props} className="relative flex min-h-svh w-full" style={style}>
        {children}
      </div>
    </SidebarContext.Provider>
  );
}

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
          className="w-64"
        >
          <SheetTitle className="sr-only">主导航</SheetTitle>
          <SheetDescription className="sr-only">选择管理工作区</SheetDescription>
          <aside
            aria-label={ariaLabel}
            className="flex h-full min-h-0 flex-col"
          >
            {children}
          </aside>
        </SheetContent>
      </Sheet>
    );
  }
  return (
    <motion.aside
      aria-label={ariaLabel}
      inert={!open}
      initial={false}
      animate={{
        x: open ? 0 : -280,
        opacity: open ? 1 : 0,
        scale: open ? 1 : 0.98,
      }}
      transition={{ duration: 0.34, ease: SIDEBAR_EASE }}
      className={cn(
        "fixed inset-y-4 left-4 z-40 flex w-[calc(var(--sidebar-width)-1rem)] flex-col overflow-hidden rounded-[22px] bg-[var(--cb-surface)] text-[var(--cb-text)] shadow-[inset_0_0_0_1px_var(--cb-line),var(--cb-shadow)]",
        !open && "pointer-events-none",
        className,
      )}
    >
      {children}
    </motion.aside>
  );
}

export function SidebarInset({ className, ...props }: ComponentProps<"main">) {
  const { open, isNarrow } = useSidebar();
  return (
    <main
      {...props}
      className={cn(
        "relative min-w-0 flex-1 transition-[padding] duration-350 ease-[cubic-bezier(0.16,1,0.3,1)]",
        className,
      )}
      style={{
        paddingInlineStart:
          open && !isNarrow ? "var(--sidebar-width)" : "0px",
      }}
    />
  );
}

export function SidebarTrigger(props: ComponentProps<typeof Button>) {
  const { toggle, open, isNarrow, mobileOpen } = useSidebar();
  return (
    <Button
      variant="ghost"
      size="icon-sm"
      aria-expanded={isNarrow ? mobileOpen : open}
      onClick={toggle}
      {...props}
    >
      <PanelLeft />
    </Button>
  );
}

export function SidebarHeader({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      className={cn("flex shrink-0 items-center gap-3 px-5 pb-2 pt-5", className)}
      {...props}
    />
  );
}

export function SidebarContent({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      className={cn("min-h-0 flex-1 overflow-auto px-3 pb-2", className)}
      {...props}
    />
  );
}

export function SidebarFooter({ className, ...props }: ComponentProps<"div">) {
  return (
    <div
      className={cn("mt-auto shrink-0 space-y-2 p-3", className)}
      {...props}
    />
  );
}

export function SidebarGroup(props: ComponentProps<"div">) {
  return <div {...props} />;
}

export function SidebarGroupLabel({
  className,
  ...props
}: ComponentProps<"div">) {
  return (
    <div
      className={cn(
        "px-3 pb-1.5 pt-3 text-xs font-semibold tracking-[0.05em] text-[var(--cb-faint)]",
        className,
      )}
      {...props}
    />
  );
}

export function SidebarMenu({ className, ...props }: ComponentProps<"ul">) {
  return <ul className={cn("space-y-0.5 md:space-y-px", className)} {...props} />;
}

export function SidebarMenuItem(props: ComponentProps<"li">) {
  return <li {...props} />;
}

export function SidebarMenuBadge({
  className,
  ...props
}: ComponentProps<"span">) {
  return (
    <span
      className={cn("ml-auto text-xs opacity-75", className)}
      {...props}
    />
  );
}

export function SidebarMenuButton({
  isActive,
  asChild,
  children,
  ...props
}: ComponentProps<"span"> & { isActive?: boolean; asChild?: boolean }) {
  return (
    <span
      {...props}
      className={cn(
        "relative flex w-full items-center gap-2.5 rounded-full px-3.5 py-2 text-control transition-colors duration-200 md:h-8 md:py-0 [&_svg]:size-4",
        isActive
          ? "font-semibold text-[var(--cb-on-pill)]"
          : "text-[var(--cb-muted)] hover:bg-[var(--cb-well)] hover:text-[var(--cb-text)]",
      )}
    >
      {isActive && (
        <motion.span
          layoutId="metapi-sidebar-active-pill"
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 rounded-full bg-[var(--cb-pill)] shadow-xs"
          transition={{ type: "spring", stiffness: 420, damping: 34, mass: 0.7 }}
        />
      )}
      <span className="relative z-[1] flex min-w-0 flex-1 items-center gap-2.5 [&>span]:contents">
        {children}
      </span>
    </span>
  );
}
