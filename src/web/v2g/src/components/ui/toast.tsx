import type { CSSProperties, ReactNode } from "react";
import { Toast as BaseToast } from "@animate-ui/react/primitives/base-ui/toast";
import { X } from "lucide-react";

const manager = BaseToast.createToastManager();

export const toast = {
  success: (title: string) =>
    manager.add({ title, type: "success", timeout: 3200 }),
  error: (title: string) =>
    manager.add({ title, type: "error", timeout: 5000 }),
  info: (title: string) => manager.add({ title, type: "info", timeout: 3200 }),
};

function ToastViewport() {
  const { toasts } = BaseToast.useToastManager();
  return (
    <BaseToast.Portal>
      <BaseToast.Viewport className="fixed right-4 bottom-4 z-300 w-[calc(100vw-2rem)] outline-none sm:right-6 sm:bottom-6 sm:w-90">
        {toasts.map((item) => (
          <BaseToast.Root
            key={item.id}
            toast={item}
            style={{ "--gap": "0.625rem" } as CSSProperties}
            className="cb-tip absolute right-0 bottom-0 left-auto z-[calc(1000-var(--toast-index,0))] w-full origin-bottom select-none rounded-2xl transition-[transform,opacity] duration-300 data-[swiping]:transition-none data-[ending-style]:opacity-0 data-[limited]:opacity-0"
          >
            <BaseToast.Content className="flex items-center gap-3 px-4 py-3">
              <div className="min-w-0 flex-1">
                <BaseToast.Title className="text-control font-semibold leading-snug" />
                <BaseToast.Description className="mt-0.5 text-xs opacity-75" />
              </div>
              <BaseToast.Close
                aria-label="关闭"
                className="ml-auto inline-flex size-6 flex-none cursor-pointer items-center justify-center rounded-full opacity-70 hover:opacity-100"
              >
                <X className="size-3.5" />
                <span className="sr-only">Close</span>
              </BaseToast.Close>
            </BaseToast.Content>
          </BaseToast.Root>
        ))}
      </BaseToast.Viewport>
    </BaseToast.Portal>
  );
}

export function Notifications({ children }: { children: ReactNode }) {
  return (
    <BaseToast.Provider toastManager={manager} limit={3}>
      {children}
      <ToastViewport />
    </BaseToast.Provider>
  );
}
