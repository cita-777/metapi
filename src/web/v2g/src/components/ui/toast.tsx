import type { CSSProperties, ReactNode } from "react";
import { Toast as BaseToast } from "@animate-ui/react/primitives/base-ui/toast";
import { X } from "lucide-react";
import { ErrorDetail, ErrorText } from "@/components/shared/ErrorText";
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

/** 没做成的一项：是哪一个，为什么。 */
export interface FailedThing {
  name?: string;
  error: string | Error;
}

export type UndoResult =
  | { aborted: true }
  | { aborted: false; failed: readonly FailedThing[]; restored: boolean; superseded: boolean };

interface ToastData {
  error: string | Error;
  failures?: readonly FailedThing[];
}

/** 用同一个 id 再弹一次，会在原处换掉上一条，“正在检测”做完就变成“检测已完成”。 */
interface Same {
  id?: string;
}

/** 留到关掉的失败提示。 */
const kept = new Set<string>();

function show(options: {
  id?: string;
  title: ReactNode;
  type: "success" | "error" | "info" | "loading";
  timeout: number;
  priority?: "low" | "high";
  description?: ReactNode;
  data?: ToastData;
  actionProps?: { children: ReactNode; onClick: () => void };
}): string {
  // 换掉上一条时，它的按钮和明细不能留下来。
  const id = manager.add({ description: undefined, data: undefined, actionProps: undefined, priority: "low", ...options });
  if (options.type === "error" && options.timeout === 0) kept.add(id);
  else kept.delete(id);
  return id;
}

export const toast = {
  /** 传入 undo 时带“撤销”按钮，多留一会儿，撤销结果写在同一条提示里。 */
  success(title: string, { id, undo }: Same & { undo?: () => Promise<UndoResult> } = {}): string {
    const shown = show({
      id,
      title,
      type: "success",
      timeout: undo ? 8000 : 3200,
      ...(undo && {
        actionProps: {
          children: "撤销",
          onClick: () => {
            toast.working("正在撤销…", { id: shown });
            void undo().then((result) => {
              if (result.aborted) toast.close(shown);
              else if (result.failed.length > 0) toast.failed("没有撤销", result.failed, { id: shown });
              else if (!result.restored) toast.info("状态已变化，未撤销", { id: shown });
              else if (result.superseded) toast.info("其余改动已撤销", { id: shown });
              else toast.success("已撤销", { id: shown });
            });
          },
        },
      }),
    });
    return shown;
  },
  error: (error: string | Error): string =>
    show({ title: error instanceof Error ? error.message : error, type: "error", timeout: 5000, data: { error } }),
  info: (title: string, { id }: Same = {}): string => show({ id, title, type: "info", timeout: 3200 }),
  /** 正在做的事，做完再用同一个 id 换成结果。能中途停下的传入 stop，带“停止”按钮。 */
  working: (title: string, { id, stop }: Same & { stop?: () => void } = {}): string =>
    show({
      id,
      title,
      type: "loading",
      timeout: 0,
      ...(stop && { actionProps: { children: "停止", onClick: stop } }),
    }),
  /** 没做成的事。几件一起做时逐个写明是哪个、为什么，留到关掉。 */
  failed: (error: string | Error, failures?: readonly FailedThing[], { id }: Same = {}): string =>
    show({
      id,
      title: <ErrorText error={error} status={statusOf(error)} />,
      description: failures?.length ? <Failures items={failures} /> : undefined,
      type: "error",
      timeout: 0,
      priority: "high",
      data: { error, failures },
    }),
  close: (id: string) => manager.close(id),
  /** 重新做一次之前，收起上一次的失败提示。 */
  closeFailed(id: string) {
    if (kept.delete(id)) manager.close(id);
  },
  /** 换了页面，之前的失败提示已经看过，过一会儿自己收起。 */
  settle() {
    for (const id of kept) manager.update(id, { timeout: 5000 });
    kept.clear();
  },
};

/** 朗读用的一份不带按钮，显示的一份可以查看原文。 */
function Failures({ items, expandable }: { items: readonly FailedThing[]; expandable?: boolean }) {
  return (
    <ul className="grid gap-1.5">
      {items.map(({ name, error }, index) => (
        <li key={index} className="break-words">
          {name && <span translate="no" className="mr-2 font-semibold">{name}</span>}
          <ErrorText error={error} status={statusOf(error)} expandable={expandable} />
        </li>
      ))}
    </ul>
  );
}

function ToastViewport() {
  const { toasts } = BaseToast.useToastManager<ToastData>();
  const { language, t } = useOptionalI18n() ?? FALLBACK_I18N;
  return (
    <BaseToast.Portal>
      {/* 放在顶部：抽屉和对话框的主按钮都在底部，提示不能挡住它们。窄屏再让出顶栏的导航按钮。 */}
      <BaseToast.Viewport aria-label="通知" className="fixed inset-x-4 top-20 z-300 mx-auto outline-none sm:top-4 sm:w-90">
        {toasts.map((item) => {
          const { error, failures } = item.data ?? {};
          const reason = error === undefined
            ? undefined
            : formatErrorDisplay(error, { language, translate: t, status: statusOf(error) });
          return (
            <BaseToast.Root
              key={item.id}
              toast={item}
              swipeDirection={["up", "right"]}
              style={{ "--gap": "0.625rem" } as CSSProperties}
              className="cb-tip absolute inset-x-0 top-0 z-[calc(1000-var(--toast-index,0))] w-full origin-top select-none rounded-2xl transition-[transform,opacity] duration-300 data-[swiping]:transition-none data-[ending-style]:opacity-0 data-[limited]:opacity-0"
            >
              <BaseToast.Content className="flex items-start gap-3 px-4 py-3">
                <span
                  aria-hidden="true"
                  data-state={error === undefined ? "on" : "error"}
                  className={`cb-lamp mt-0.5 h-4 w-1.5 shrink-0 rounded-full ${item.type === "loading" ? "cb-lamp-wait" : ""}`}
                />
                <div className="min-w-0 flex-1">
                  <BaseToast.Title
                    translate={reason ? "no" : undefined}
                    className="text-control leading-snug font-semibold break-words tabular-nums"
                  >
                    {reason?.text}
                  </BaseToast.Title>
                  {failures?.length ? (
                    <BaseToast.Description render={<div />} className="mt-1.5 max-h-44 overflow-y-auto text-xs leading-relaxed">
                      <Failures items={failures} expandable />
                    </BaseToast.Description>
                  ) : null}
                  {/* 展开原文后不再自动消失，留出时间看完和复制。 */}
                  {reason?.detail && (
                    <ErrorDetail detail={reason.detail} onExpand={() => manager.update(item.id, { timeout: 0 })} />
                  )}
                </div>
                <BaseToast.Action className="-my-1 shrink-0 cursor-pointer rounded-full bg-[color-mix(in_srgb,currentColor_14%,transparent)] px-3 py-1 text-xs leading-5 font-semibold outline-none hover:bg-[color-mix(in_srgb,currentColor_24%,transparent)] focus-visible:ring-2 focus-visible:ring-current" />
                {item.type !== "loading" && (
                  <BaseToast.Close
                    aria-label="关闭"
                    className="-my-0.5 inline-flex size-6 flex-none cursor-pointer items-center justify-center rounded-full opacity-70 outline-none hover:opacity-100 focus-visible:ring-2 focus-visible:ring-current"
                  >
                    <X className="size-3.5" />
                    <span className="sr-only">关闭</span>
                  </BaseToast.Close>
                )}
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
