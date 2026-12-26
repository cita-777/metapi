import {
  isValidElement,
  useEffect,
  useId,
  useRef,
  useState,
  type ComponentProps,
  type ReactNode,
} from "react";
import { ChevronDown, Plus } from "lucide-react";
import { toast } from "@/components/ui/toast";
import { Button } from "@/components/ui/button";
import { Combobox } from "@/components/ui/combobox";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/controls";
import { Switch } from "@/components/ui/controls";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/controls";
import {
  Sheet,
  SheetContent,
  SheetHeader,
  SheetTitle,
  SheetDescription,
  SheetBody,
  SheetFooter,
} from "@/components/ui/overlays";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  ConfirmationPopover,
  ConfirmationPopoverTrigger,
  ConfirmationPopoverContent,
} from "@/components/ui/overlays";
import { ErrorText } from "./ErrorText";
import { PiMascot } from "./PiMascot";
import { CorbelRiseTitle } from "@/components/ui/corbel-dashboard";
import { cn } from "@/lib/utils";
import { formatCompactNumber, formatInteger } from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';
import { copyToClipboard } from '../../../../browser';

export function PageHeading({
  title,
  count,
  action,
  extra,
}: {
  title: string;
  /** 记录总数，用浅色跟在标题后面。 */
  count?: number;
  action?: ReactNode;
  extra?: ReactNode;
}) {
  return (
    <div className="flex min-h-10 flex-wrap items-center justify-between gap-x-4 gap-y-3">
      <div className="flex min-w-0 flex-wrap items-center gap-3">
        <CorbelRiseTitle text={title} />
        {count !== undefined && count > 0 && (
          <span
            title={formatInteger(count)}
            className="text-2xl leading-[1.16] font-semibold tracking-[-0.025em] text-(--cb-faint)/80 tabular-nums sm:text-title"
          >
            {formatCompactNumber(count)}
          </span>
        )}
        {extra}
      </div>
      {action && (
        <div className="flex flex-wrap items-center gap-2">{action}</div>
      )}
    </div>
  );
}
export function CreateButton({
  children,
  onClick,
}: {
  children: ReactNode;
  onClick: () => void;
}) {
  return (
    <Button onClick={onClick} size="sm">
      <Plus />
      {children}
    </Button>
  );
}
export function Field({
  label,
  children,
  hint,
  action,
  group = false,
}: {
  label: string;
  children: ReactNode;
  hint?: ReactNode;
  /** 标签右侧的小操作，例如跳去新建。 */
  action?: ReactNode;
  /** 里面是一组按钮而不是单个输入框时用。label 元素会把点击转给第一个按钮。 */
  group?: boolean;
}) {
  // 按钮放在 label 里会被当成它对应的控件，点标签文字就等于点按钮，所以放在外面。
  if (action && !group)
    return (
      <div className="relative grid min-w-0 content-start">
        <Field label={label} hint={hint}>
          {children}
        </Field>
        <span className="absolute top-0 right-0 flex min-h-5 items-center">{action}</span>
      </div>
    );
  const Comp = group ? "div" : "label";
  return (
    <Comp
      {...(group ? { role: "group", "aria-label": label } : {})}
      className="grid min-w-0 content-start gap-2 text-sm"
    >
      <span className="flex min-h-5 items-center justify-between gap-3">
        <span className="text-control font-semibold">{label}</span>
        {action}
      </span>
      {children}
      {hint && (
        <span className="text-xs leading-relaxed text-muted-foreground">
          {hint}
        </span>
      )}
    </Comp>
  );
}
/** 表单里少用的设置。收起时不挂载内容，隐藏字段不会挡住表单提交；已填的值由调用方保存。 */
export function FormSection({
  title,
  children,
  defaultOpen = false,
}: {
  title: string;
  children: ReactNode;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <Collapsible
      open={open}
      onOpenChange={setOpen}
      className="border-t border-[var(--cb-line)] pt-2"
    >
      <CollapsibleTrigger className="-mx-3 flex w-[calc(100%+1.5rem)] cursor-pointer items-center justify-between gap-3 rounded-control px-3 py-2.5 text-left outline-none hover:bg-[var(--cb-surface-2)] focus-visible:ring-3 focus-visible:ring-ring/40">
        <span className="min-w-0 text-control font-semibold">{title}</span>
        <ChevronDown
          className={cn(
            "size-4 shrink-0 text-muted-foreground transition-transform duration-200",
            open && "rotate-180",
          )}
        />
      </CollapsibleTrigger>
      <CollapsibleContent>
        <div className="space-y-5 pt-3 pb-1">{children}</div>
      </CollapsibleContent>
    </Collapsible>
  );
}
export function Choice({
  value,
  onChange,
  options,
  label,
  placeholder,
  disabled,
  tiles = false,
  searchable,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  options: { value: string; label: string; translate?: boolean; icon?: ReactNode }[];
  label: string;
  placeholder?: string;
  disabled?: boolean;
  /** 选项很少时直接平铺出来，不用点开下拉框。外层的 Field 要加 group。 */
  tiles?: boolean;
  /** 选项数量变化时仍可按名称或值搜索。 */
  searchable?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  const selected = options.find((option) => option.value === value);
  if (tiles) return (
    <div role="group" aria-label={t(label)} className={cn("grid grid-cols-2 gap-1.5 sm:auto-cols-fr sm:grid-flow-col sm:grid-cols-none", className)}>
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          disabled={disabled}
          aria-pressed={option.value === value}
          translate={option.translate === false ? "no" : undefined}
          onClick={() => onChange(option.value)}
          className={cn(
            "flex min-h-11 min-w-0 cursor-pointer items-center justify-center gap-2 rounded-control px-2.5 py-2 text-control font-semibold transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/40 disabled:pointer-events-none disabled:opacity-50",
            option.value === value
              ? "bg-[var(--cb-pill)] text-[var(--cb-on-pill)]"
              : "cb-well cb-muted hover:bg-[var(--cb-line)] hover:text-[var(--cb-text)]",
          )}
        >
          {option.icon}
          <span className="truncate">{option.label}</span>
        </button>
      ))}
    </div>
  );
  if (searchable ?? options.length > 15) return (
    <Combobox options={options} value={value} onValueChange={onChange} disabled={disabled}
      aria-label={label} placeholder={placeholder} searchPlaceholder="搜索选项…" className={className} />
  );
  return (
    <Select value={value} onValueChange={onChange} disabled={disabled}>
      <SelectTrigger
        data-slot="choice-trigger"
        aria-label={t(label)}
        className={cn("w-full min-w-0", className)}
      >
        <SelectValue className="min-w-0 truncate" placeholder={placeholder} title={selected?.translate === false ? selected.label : t(selected?.label ?? '')} translate={selected?.translate === false ? 'no' : undefined} />
      </SelectTrigger>
      <SelectContent>
        {options.map((o) => (
          <SelectItem key={o.value} value={o.value} translate={o.translate === false ? 'no' : undefined}>
            {o.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
export function Toggle({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string;
  hint?: ReactNode;
  checked: boolean;
  disabled?: boolean;
  onChange: (v: boolean) => void;
}) {
  const id = useId();
  return (
    <div className="flex min-h-11 items-center justify-between gap-4 rounded-control bg-[var(--cb-well)] px-4 py-2.5">
      <label htmlFor={id} className="min-w-0 flex-1 cursor-pointer text-sm">
        <span className="text-control font-semibold">{label}</span>
        {hint && (
          <span className="mt-0.5 block text-xs text-muted-foreground">
            {hint}
          </span>
        )}
      </label>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </div>
  );
}
/** 文字被截断时放进 title 的全文。只认单独一段文字，或只包着一段文字的元素。 */
function plainText(node: ReactNode): string | undefined {
  const content = isValidElement<{ children?: ReactNode }>(node) ? node.props.children : node;
  return typeof content === "string" ? content : undefined;
}

export function Editor({
  title,
  translateTitle = true,
  avatar,
  description,
  children,
  onClose,
  onSave,
  error,
  notice,
  saveLabel = "保存更改",
  savingLabel = "保存中…",
  saving = false,
  draft,
  footer,
  footerStart,
}: {
  title: string;
  /** 标题是用户命名或已翻译的文案时，跳过自动翻译。 */
  translateTitle?: boolean;
  /** 正在编辑或查看的对象，放在标题左侧。 */
  avatar?: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  onClose: () => void;
  onSave?: () => void;
  error?: string | Error | null;
  /** 保存过程中的进度，或失败后还剩哪些步骤。 */
  notice?: string;
  saveLabel?: string;
  savingLabel?: string;
  saving?: boolean;
  /** 表单当前内容。传入后，内容有改动时点遮罩、按 Esc 或点右上角关闭都会先确认。 */
  draft?: unknown;
  /** 只查看、不保存的抽屉在底部放的操作。 */
  footer?: ReactNode;
  /** 放在底部最左边的次要操作，例如“发送测试”。 */
  footerStart?: ReactNode;
}) {
  const id = useId();
  const content = JSON.stringify(draft);
  const [initial] = useState(content);
  const [confirming, setConfirming] = useState(false);
  const saveButton = useRef<HTMLButtonElement>(null);
  // 保存时按钮会禁用，浏览器随之丢掉焦点。失败后还给按钮，键盘用户不用从头再找。
  useEffect(() => {
    if (error && !saving && document.activeElement === document.body) saveButton.current?.focus();
  }, [error, saving]);
  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (open) return;
        if (draft !== undefined && content !== initial) setConfirming(true);
        else onClose();
      }}
    >
      <SheetContent
        side="right"
        className="w-full sm:max-w-xl"
        closeLabel={`关闭${title}`}
      >
        <SheetHeader className={cn(avatar && "flex-row items-center gap-3.5")}>
          {avatar}
          <div className="grid min-w-0 gap-0.5">
            <SheetTitle translate={translateTitle ? undefined : 'no'}>{title}</SheetTitle>
            {description && (
              <SheetDescription title={plainText(description)} className="truncate">
                {description}
              </SheetDescription>
            )}
          </div>
        </SheetHeader>
        <SheetBody>
          <form
            id={id}
            className="space-y-6"
            onSubmit={(e) => {
              e.preventDefault();
              onSave?.();
            }}
          >
            {children}
          </form>
        </SheetBody>
        {/* 放在滚动区外，长表单里也能看到保存进度和失败原因。 */}
        {notice && (
          <p role="status" className="mx-7 mb-3 shrink-0 text-xs leading-relaxed text-muted-foreground max-sm:mx-5">
            {notice}
          </p>
        )}
        {error && (
          <p
            role="alert"
            className="mx-7 mb-3 max-h-32 shrink-0 overflow-y-auto rounded-control bg-[var(--cb-down-soft)] px-4 py-3 text-xs font-medium break-words text-[var(--cb-down)] max-sm:mx-5"
          >
            <ErrorText error={error} expandable />
          </p>
        )}
        <SheetFooter className="flex-row justify-end">
          {footerStart && <div className="mr-auto">{footerStart}</div>}
          <Button variant="ghost" onClick={onClose}>
            {onSave ? "取消" : "关闭"}
          </Button>
          {onSave && (
            <Button ref={saveButton} type="submit" form={id} disabled={saving}>
              {saving ? savingLabel : saveLabel}
            </Button>
          )}
          {footer}
        </SheetFooter>
      </SheetContent>
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>放弃未保存的更改？</AlertDialogTitle>
            <AlertDialogDescription>
              关闭后，刚才填写的内容不会保留。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>继续编辑</AlertDialogCancel>
            <AlertDialogAction onClick={onClose}>放弃更改</AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Sheet>
  );
}
/** 批量删除、重置这类不便撤销的操作先确认再执行。 */
export function ConfirmButton({
  title,
  description,
  confirmLabel = "确认",
  onConfirm,
  children,
  ...props
}: Omit<ComponentProps<typeof Button>, "title" | "onClick"> & {
  title: ReactNode;
  description: ReactNode;
  confirmLabel?: string;
  onConfirm: () => void;
}) {
  return (
    <ConfirmationPopover>
      <ConfirmationPopoverTrigger asChild>
        <Button {...props}>{children}</Button>
      </ConfirmationPopoverTrigger>
      <ConfirmationPopoverContent
        title={title}
        description={description}
        confirmLabel={confirmLabel}
        cancelLabel="取消"
        onConfirm={onConfirm}
      />
    </ConfirmationPopover>
  );
}
/** 标题和按钮能说清楚时不写说明；什么都不传时表示筛选没有结果。 */
export function EmptyMessage({
  title,
  children = title ? undefined : "没有匹配的记录",
  action,
  state = "unknown",
}: {
  title?: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  state?: "idle" | "working" | "success" | "warning" | "error" | "unknown";
}) {
  return (
    <div className="flex flex-col items-center gap-3 px-6 py-16 text-center text-sm text-muted-foreground">
      <PiMascot state={state} size={88} follow />
      {title && (
        <p className="mt-1 text-xl font-semibold tracking-[-0.02em] text-foreground">{title}</p>
      )}
      {children && (
        <p className="max-w-md text-balance leading-relaxed">{children}</p>
      )}
      {action && (
        <div className="mt-2 flex flex-wrap justify-center gap-2">{action}</div>
      )}
    </div>
  );
}
export async function copyText(value: string, message = "已复制"): Promise<boolean> {
  try {
    await copyToClipboard(value);
    toast.success(message);
    return true;
  } catch {
    toast.error("未能访问剪贴板，请手动复制");
    return false;
  }
}
export type ListStatus = "loading" | "error" | "ready";
export function listStatus(...resources: { data: unknown; error: unknown }[]): ListStatus {
  const missing = resources.filter((resource) => !resource.data);
  if (missing.length === 0) return "ready";
  return missing.some((resource) => resource.error) ? "error" : "loading";
}
