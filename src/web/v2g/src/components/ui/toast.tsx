import type { CSSProperties, ReactNode } from "react";
import { Toast as BaseToast } from "@animate-ui/react/primitives/base-ui/toast";
import { X } from "lucide-react";
import { ErrorDetail } from "@/components/shared/ErrorText";
import { formatErrorDisplay } from "../../../../domain/errorMessage";
import { translateText, useOptionalI18n } from "../../i18n";

const manager = BaseToast.createToastManager();

const FALLBACK_I18N = {
  language: "zh" as const,
  t: (text: string) => translateText(text, "zh"),
};

function statusOf(value: unknown): number | undefined {
  if (!value || typeof value !== "object" || !("status" in value)) return undefined;
  const status = (value as { status?: unknown }).status;
  return typeof status === "number" ? status : undefined;
}

export const toast = {
  success: (title: string) =>
    manager.add({ title, type: "success", timeout: 3200 }),
  error: (title: string | Error) => {
    const status = statusOf(title);
    return manager.add({
      title: title instanceof Error ? title.message : title,
      type: "error",
      timeout: 5000,
      ...(status !== undefined ? { data: { status } } : {}),
    });
  },
  info: (title: string) => manager.add({ title, type: "info", timeout: 3200 }),
};

function ToastViewport() {
  const { toasts } = BaseToast.useToastManager();
  const { language, t } = useOptionalI18n() ?? FALLBACK_I18N;
  return (
    <BaseToast.Portal>
      {/* 放在顶部：抽屉和对话框的主按钮都在底部，提示不能挡住它们。窄屏再让出顶栏的导航按钮。 */}
      <BaseToast.Viewport aria-label="通知" className="fixed inset-x-4 top-20 z-300 mx-auto outline-none sm:top-4 sm:w-90">
        {toasts.map((item) => {
          const isError = item.type === "error";
          const error = isError
            ? formatErrorDisplay(item.title, {
                language,
                translate: t,
                status: statusOf(item.data),
              })
            : undefined;
          return (
            <BaseToast.Root
              key={item.id}
              toast={item}
              swipeDirection={["up", "right"]}
              style={{ "--gap": "0.625rem" } as CSSProperties}
              className="cb-tip absolute inset-x-0 top-0 z-[calc(1000-var(--toast-index,0))] w-full origin-top select-none rounded-2xl transition-[transform,opacity] duration-300 data-[swiping]:transition-none data-[ending-style]:opacity-0 data-[limited]:opacity-0"
            >
              <BaseToast.Content className="flex items-center gap-3 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <BaseToast.Title
                    translate={isError ? "no" : undefined}
                    className="text-control font-semibold leading-snug"
                  >
                    {error?.text}
                  </BaseToast.Title>
                  <BaseToast.Description className="mt-0.5 text-xs opacity-75" />
                  {/* 展开原文后不再自动消失，留出时间看完和复制。 */}
                  {error?.detail && (
                    <ErrorDetail detail={error.detail} onExpand={() => manager.update(item.id, { timeout: 0 })} />
                  )}
                </div>
                <BaseToast.Close
                  aria-label="关闭"
                  className="ml-auto inline-flex size-6 flex-none cursor-pointer items-center justify-center rounded-full opacity-70 hover:opacity-100"
                >
                  <X className="size-3.5" />
                  <span className="sr-only">关闭</span>
                </BaseToast.Close>
              </BaseToast.Content>
            </BaseToast.Root>
          );
        })}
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
