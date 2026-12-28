import {
  createContext,
  isValidElement,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ComponentProps,
  type FocusEvent,
  type ReactNode,
} from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { ChevronDown, ChevronLeft, ChevronRight, Pencil, Plus } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Combobox } from "@/components/ui/combobox";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/controls";
import { Input, Switch } from "@/components/ui/controls";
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
  ConfirmationPopover,
  ConfirmationPopoverTrigger,
  ConfirmationPopoverContent,
} from "@/components/ui/overlays";
import { afterDrawerClose } from "./address";
import { useDock } from "./dock";
import { InnerDrawers, Leave, useShell } from "./Drawers";
import { ErrorText } from "./ErrorText";
import { LeaveBar } from "./LeaveBar";
import { guardBack, releaseBack } from "./leaving";
import { PiMascot } from "./PiMascot";
import { openRecord } from "./records";
import { pressUnder, RecordSteps } from "./RecordSteps";
import { CORBEL_CALM, CorbelRiseTitle } from "@/components/ui/corbel-dashboard";
import { cn } from "@/lib/utils";
import { getAuthSession, isCurrentAuthSession, type AuthSession } from '../../../../authSession';
import { formatCompactNumber, formatInteger } from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';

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
  inline = false,
  bare = false,
}: {
  label: string;
  children: ReactNode;
  hint?: ReactNode;
  /** 标签右侧的小操作，例如跳去新建。 */
  action?: ReactNode;
  /** 里面是一组按钮而不是单个输入框时用。label 元素会把点击转给第一个按钮。 */
  group?: boolean;
  /** 数字、日期这类短的值：标签在左，值靠右，一项一行。说明写在这一行下面。 */
  inline?: boolean;
  /** 上面的标题已经说了是什么时，标签只留给读屏。 */
  bare?: boolean;
}) {
  // 按钮放在 label 里会被当成它对应的控件，点标签文字就等于点按钮，所以放在外面。
  if (action && !group)
    return (
      <div className="relative grid min-w-0 content-start">
        <Field bare={bare} label={label} hint={hint}>
          {children}
        </Field>
        <span className="absolute top-0 right-0 flex min-h-5 items-center">{action}</span>
      </div>
    );
  const Comp = group ? "div" : "label";
  const role = group ? { role: "group", "aria-label": label } : {};
  if (inline)
    return (
      <div className={cn("grid min-w-0 gap-1.5 text-sm", SETTING)}>
        <Comp {...role} className="flex min-h-9 items-center justify-between gap-4">
          <span className="min-w-0 text-control font-semibold">{label}</span>
          <span className="flex shrink-0 justify-end">{children}</span>
        </Comp>
        {hint && <div className="-mt-1 text-xs leading-relaxed text-muted-foreground">{hint}</div>}
      </div>
    );
  return (
    <Comp {...role} className="grid min-w-0 content-start gap-2 text-sm">
      {/* 一行放不下时，右边的操作换到标签下面。空出来的宽度先给标签，操作单独一行时才轮到它。 */}
      <span className={cn("flex min-h-5 flex-wrap items-center gap-x-3 gap-y-2", bare && "sr-only")}>
        <span className="grow-999 text-control font-semibold">{label}</span>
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
/** 标签右边的小操作，例如“重新识别”。不比标签占更多高度，不把输入框往下推。 */
export function FieldAction({ className, ...props }: ComponentProps<typeof Button>) {
  return (
    <Button
      {...props}
      variant="ghost"
      size="xs"
      className={cn("-my-1 -mr-2.5 h-7 px-2.5 text-muted-foreground hover:text-foreground", className)}
    />
  );
}
/** 名称下面的几项事实，一项一段。放不下的整项不写，不留半截的词。 */
export function Facts({ children }: { children: ReactNode }) {
  return <span className="flex h-5 flex-wrap gap-x-3 overflow-hidden leading-5">{children}</span>;
}
/** 一行一项的设置。几项挨着时是一张清单，间距比分开的几栏小。 */
const SETTING = "cb-setting [&:has(+.cb-setting)]:mb-2";
/** 一行里的短输入框，内容靠右。单位跟着数字，留空时不写。 */
export function ShortInput({
  before,
  after,
  className,
  ...props
}: ComponentProps<typeof Input> & { before?: string; after?: string }) {
  const filled = props.value !== "" && props.value !== undefined;
  const unit = "pointer-events-none absolute text-control text-muted-foreground";
  return (
    <span className="relative flex w-44 items-center">
      {before && filled && <span aria-hidden="true" className={cn(unit, "left-3.5")}>{before}</span>}
      <Input
        {...props}
        className={cn(
          "h-9 px-3.5 text-right text-control tabular-nums md:text-control [&::-webkit-inner-spin-button]:appearance-none",
          after && filled && "pr-10",
          className,
        )}
      />
      {after && filled && <span aria-hidden="true" className={cn(unit, "right-3.5")}>{after}</span>}
    </span>
  );
}
/** 和 ShortInput 一样大小的按钮，点开再选，例如日期。图标在左，值靠右。 */
export const SHORT_TRIGGER =
  "h-9 w-44 justify-between gap-1.5 rounded-control border-transparent bg-[var(--cb-well)] bg-clip-border px-3.5 text-control font-normal tabular-nums shadow-none hover:bg-[var(--cb-line)] aria-expanded:bg-[var(--cb-line)] active:scale-100 dark:border-transparent dark:bg-[var(--cb-well)] [&_svg]:size-3.5 [&_svg]:text-muted-foreground";
// 几段挨着时是一组，只在最上面画一条线。
const SECTION =
  "cb-section border-t border-[var(--cb-line)] pt-2 [&:has(+.cb-section)]:mb-0 [.cb-section+&]:border-t-0 [.cb-section+&]:pt-0";
const SECTION_ROW =
  "-mx-3 flex w-[calc(100%+1.5rem)] cursor-pointer items-center gap-3 rounded-control px-3 py-2.5 text-left outline-none hover:bg-[var(--cb-surface-2)] focus-visible:ring-3 focus-visible:ring-ring/40";
/** 和折叠段排在一起，点开进到面板的第二层，内容见 Editor 的 inner。 */
export function SectionLink({ title, summary, onOpen }: { title: string; summary?: ReactNode; onOpen: () => void }) {
  return (
    <div className={SECTION}>
      <button type="button" onClick={onOpen} className={SECTION_ROW}>
        <span className="shrink-0 text-control font-semibold">{title}</span>
        <span className="min-w-0 flex-1 truncate text-right text-control">{summary}</span>
        <ChevronRight aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
      </button>
    </div>
  );
}
/** 第二层的标题，点一下回到第一层。右边放这一层的操作。 */
export function InnerHeading({ title, onBack, children }: { title: string; onBack: () => void; children?: ReactNode }) {
  return (
    <div className="-mx-3 flex min-h-10 items-center justify-between gap-3">
      <button
        type="button"
        data-inner-back
        title="返回"
        onClick={onBack}
        className="flex h-10 cursor-pointer items-center gap-1.5 rounded-control pr-3.5 pl-2 text-control font-semibold outline-none hover:bg-[var(--cb-surface-2)] focus-visible:ring-3 focus-visible:ring-ring/40"
      >
        <ChevronLeft aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
        {title}
      </button>
      {children}
    </div>
  );
}
/** 表单里少用的设置。收起时不挂载内容，隐藏字段不会挡住表单提交；已填的值由调用方保存。 */
export function FormSection({
  title,
  summary = [],
  plain,
  children,
  defaultOpen = false,
}: {
  title: string;
  /** 收起时在右边写出里面改过什么，一项一段。放不下的整项不写。 */
  summary?: ReactNode[];
  /** 什么都没有改过时写的，例如“自动检测”，颜色更浅。 */
  plain?: ReactNode;
  children: ReactNode;
  defaultOpen?: boolean;
}) {
  const id = useId();
  const [open, setOpen] = useState(defaultOpen);
  const said = summary.filter(Boolean);
  return (
    <Collapsible
      open={open}
      onOpenChange={setOpen}
      className={SECTION}
    >
      <CollapsibleTrigger
        aria-labelledby={`${id}-title`}
        aria-describedby={`${id}-said`}
        className={SECTION_ROW}
      >
        <span id={`${id}-title`} className="shrink-0 text-control font-semibold">{title}</span>
        {/* 展开后内容就在下面，不用再写。 */}
        <span
          id={`${id}-said`}
          className={cn(
            "flex h-5 min-w-0 flex-1 flex-wrap justify-end gap-x-3 overflow-hidden text-control transition-opacity duration-200",
            said.length === 0 && "text-(--cb-faint)",
            open && "opacity-0",
          )}
        >
          {said.length > 0
            ? said.map((item, index) => <span key={index} title={plainText(item)} className="max-w-full truncate">{item}</span>)
            : plain}
        </span>
        <ChevronDown
          className={cn(
            "size-4 shrink-0 text-muted-foreground transition-transform duration-200",
            open && "rotate-180",
          )}
        />
      </CollapsibleTrigger>
      <CollapsibleContent>
        <div className="space-y-5 pt-3 pb-5">{children}</div>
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
  short = false,
  searchable,
  className: extra,
}: {
  value: string;
  onChange: (value: string) => void;
  /** description 只在能搜索的下拉框里显示，写在名称下面。 */
  options: { value: string; label: string; translate?: boolean; icon?: ReactNode; description?: string }[];
  label: string;
  placeholder?: string;
  disabled?: boolean;
  /** 选项很少时直接平铺出来，不用点开下拉框。外层的 Field 要加 group。 */
  tiles?: boolean;
  /** 放在一行里，和 ShortInput 一样大小。外层的 Field 要加 inline。 */
  short?: boolean;
  /** 选项数量变化时仍可按名称或值搜索。 */
  searchable?: boolean;
  className?: string;
}) {
  const { t } = useI18n();
  const selected = options.find((option) => option.value === value);
  const className = short
    ? cn("h-9 w-44 pr-3 pl-3.5 text-control data-[size=default]:h-9 [&_input]:text-control", extra)
    : extra;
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
    <div className={cn("flex min-h-9 items-center justify-between gap-4", SETTING)}>
      <label htmlFor={id} className="min-w-0 flex-1 cursor-pointer py-1 text-sm">
        <span className="text-control font-semibold [overflow-wrap:anywhere]">{label}</span>
        {hint && (
          <span className="mt-0.5 block text-xs leading-relaxed text-muted-foreground">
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

interface EditorName {
  /** 这是什么名称，读屏用。例如“密钥名称”。 */
  label: string;
  value: string;
  onChange: (value: string) => void;
  /** 留空时写什么。 */
  placeholder?: string;
  required?: boolean;
  maxLength?: number;
}

/** 名字写在标题的位置，和别的标题一样大；点一下就在原处改。按 Enter 保存，按 Esc 改回来。 */
function TitleField({
  form,
  onEnter,
  label,
  value,
  onChange,
  placeholder = "",
  ...field
}: EditorName & { form: string; onEnter: () => void }) {
  const { t } = useI18n();
  const before = useRef(value);
  return (
    <label className="cb-name" data-text={value || t(placeholder)}>
      <textarea
        {...field}
        form={form}
        rows={1}
        translate="no"
        spellCheck={false}
        autoComplete="off"
        aria-label={t(label)}
        placeholder={t(placeholder)}
        value={value}
        onFocus={() => {
          before.current = value;
        }}
        // 名字只有一行，粘贴进来的换行当成空格。
        onChange={(event) => onChange(event.target.value.replace(/\s*\n\s*/g, " "))}
        onKeyDown={(event) => {
          if (event.nativeEvent.isComposing || event.keyCode === 229) return;
          if (event.key === "Enter") {
            event.preventDefault();
            onEnter();
          } else if (event.key === "Escape" && value !== before.current) {
            event.stopPropagation();
            onChange(before.current);
          }
        }}
      />
      <Pencil aria-hidden="true" />
    </label>
  );
}

const EditorLeave = createContext<(go: () => void) => void>((go) => go());

/** 面板内的跳转和关闭面板一样，先处理没保存的改动。面板外直接跳转。 */
export function useEditorLeave() {
  return useContext(EditorLeave);
}

/** 只接管当前窗口里的站内跳转，另开标签页等操作仍交给浏览器。 */
export function GuardedLink({
  to,
  onClick,
  ...props
}: Pick<ComponentProps<typeof Link>, "to" | "target" | "onClick" | "className" | "children">) {
  const leave = useEditorLeave();
  const navigate = useNavigate();
  return (
    <Link
      {...props}
      to={to}
      onClick={(event) => {
        onClick?.(event);
        if (
          event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey ||
          event.shiftKey || event.altKey || (props.target && props.target !== "_self")
        ) return;
        event.preventDefault();
        leave(() => void navigate(to));
      }}
    />
  );
}

export function Editor({
  title,
  name,
  translateTitle = true,
  avatar,
  description,
  children,
  onClose,
  onSave,
  error,
  notice,
  saveLabel,
  savingLabel = "保存中…",
  saving = false,
  draft,
  footer,
  footerStart,
  inner,
}: {
  title: string;
  /** 正在改的东西有名字时，标题就写名字，点一下就能改。title 留给读屏。 */
  name?: EditorName;
  /** 标题是用户命名或已翻译的文案时，跳过自动翻译。 */
  translateTitle?: boolean;
  /** 正在编辑或查看的对象，放在标题左侧。 */
  avatar?: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  onClose: () => void;
  /** 离开确认里的保存完成后应关闭面板，让原来的跳转继续。 */
  onSave?: (options: { leaving: boolean }) => void;
  error?: string | Error | null;
  /** 保存过程中的进度，或失败后还剩哪些步骤。 */
  notice?: string;
  /** 按钮上写的动作。不传就是“保存更改”，没有更改时不出现。 */
  saveLabel?: string;
  savingLabel?: string;
  saving?: boolean;
  /** 表单当前内容。传入后，内容有改动时点遮罩、按 Esc 或点右上角关闭都会先确认。 */
  draft?: unknown;
  /** 只查看、不保存的抽屉在底部放的操作。 */
  footer?: ReactNode;
  /** 放在底部最左边的次要操作，例如“发送测试”。 */
  footerStart?: ReactNode;
  /** 面板的第二层，例如连接的模型，最上面放 InnerHeading。标题不动，填了一半的表单留在后面。 */
  inner?: { content: ReactNode; onBack: () => void } | null;
}) {
  const id = useId();
  const shell = useShell();
  const location = useLocation();
  const dockedWidth = useDock(shell.present);
  const docked = dockedWidth !== null;
  const content = JSON.stringify(draft);
  const [initial] = useState(content);
  const changed = draft !== undefined && content !== initial;
  const dirty = shell.present && changed;
  /** “保存更改”等有了更改才出现。“创建”“导入”这些写明了要做什么的一直在。 */
  const savable = Boolean(onSave && (saveLabel || draft === undefined || changed || saving || error));
  const still = useReducedMotion();
  const form = useRef<HTMLFormElement>(null);
  /** 有没保存的内容又要离开时先问一句，这里记着要去哪。只是关上面板时没有 next。 */
  const [leaving, setLeaving] = useState<{ next?: () => void } | null>(null);
  const leave = (next: () => void) => (dirty ? setLeaving({ next }) : next());
  const leaveEditor = (go: () => void) => leave(() => {
    releaseBack();
    go();
  });
  const shut = () => (dirty ? setLeaving({}) : onClose());
  useEffect(() => (dirty ? guardBack((resume) => setLeaving({ next: resume })) : undefined), [dirty]);
  /** 选了“保存”，存好、面板关上以后去刚才要去的地方。没存成或者又接着改，就留在这里。 */
  const next = useRef<{ go: () => void; session: AuthSession } | undefined>(undefined);
  const unchecked = useRef(false);
  const checkForm = () => {
    if (form.current?.checkValidity()) return form.current;
    if (inner) {
      unchecked.current = true;
      inner.onBack();
    } else form.current?.reportValidity();
    return null;
  };
  const saveThenGo = () => {
    checkForm()?.requestSubmit();
    setLeaving(null);
  };
  const previousContent = useRef(content);
  useEffect(() => {
    // 分步保存会暂时撤下草稿。恢复同一份草稿时，仍要去用户选好的下一条。
    const edited = content !== undefined && content !== previousContent.current;
    if (content !== undefined) previousContent.current = content;
    if (!saving && (error || edited)) next.current = undefined;
  }, [content, error, saving]);
  useEffect(() => {
    if (shell.present) return;
    const target = next.current;
    next.current = undefined;
    // 换登录身份也会收起面板，不能接着执行原会话选好的跳转。
    if (target) afterDrawerClose(location, () => {
      if (isCurrentAuthSession(target.session)) target.go();
    });
  }, [shell.present, location]);
  /** 接着改：问的话收起来，焦点回到刚才在填的地方。 */
  const field = useRef<HTMLElement | null>(null);
  const stay = () => {
    setLeaving(null);
    const back = field.current?.isConnected ? field.current : form.current?.closest<HTMLElement>('[role=dialog]');
    back?.focus({ preventScroll: true });
  };
  const keepField = {
    onFocusCapture: ({ target }: FocusEvent<HTMLElement>) => {
      field.current = target;
      setLeaving(null);
    },
    onPointerDownCapture: () => setLeaving(null),
  };
  const body = useRef<HTMLDivElement>(null);
  const deeper = Boolean(inner);
  const turned = useInnerTurn(deeper, body);
  /** 在第二层点了保存，但第一层有没填对的地方：先回去，再指出是哪里。 */
  useEffect(() => {
    if (deeper || !unchecked.current) return;
    unchecked.current = false;
    form.current?.reportValidity();
  }, [deeper]);
  const saveButton = useRef<HTMLButtonElement>(null);
  /** 从哪条记录打开的，关上以后焦点回到那一条。 */
  const opened = useRef<HTMLElement | null>(null);
  useLayoutEffect(() => {
    if (shell.present) opened.current = openRecord();
  });
  const returnFocus = () => {
    const now = document.activeElement;
    const elsewhere = docked && now !== null && now !== document.body && !now.closest('[data-dock-panel]');
    // 换成了另一条，或者已经在用页面上别的东西，焦点就不动。
    if (openRecord() || elsewhere) return false;
    return opened.current?.isConnected ? opened.current : true;
  };
  // 保存时按钮会禁用，浏览器随之丢掉焦点。失败后还给按钮，键盘用户不用从头再找。
  useEffect(() => {
    if (error && !saving && document.activeElement === document.body) saveButton.current?.focus();
  }, [error, saving]);
  const panel = (
    <InnerDrawers>
      <Sheet
        open={shell.present}
        modal={docked ? dirty && 'trap-focus' : true}
        disablePointerDismissal={docked}
        onOpenChange={(open, { reason }) => {
          if (open) return;
          // 已经在问了，再按 Esc 就是接着改。
          if (leaving && reason === 'escape-key') stay();
          else if (inner && reason === 'escape-key') inner.onBack();
          else shut();
        }}
      >
        <SheetContent
          side="right"
          replacing={shell.replacing}
          dockedWidth={dockedWidth}
          onShieldPress={
            dirty
              ? (event) => {
                  const press = pressUnder(event, onClose);
                  if (press) setLeaving({ next: press });
                  else if (leaving) stay();
                }
              : undefined
          }
          shieldDim={leaving !== null}
          actions={<RecordSteps leave={leave} />}
          finalFocus={returnFocus}
          className="w-full sm:max-w-xl"
          closeLabel={`关闭${title}`}
        >
          <Leave then={shell.remove} />
          <SheetHeader className={cn("pr-34 max-sm:pr-34", avatar && "flex-row items-center gap-3.5")}>
            {avatar}
            {/* 只有一栏，宽度跟着面板走，再长的名字也只会换行或截断。 */}
            <div className="grid min-w-0 flex-1 grid-cols-1 gap-0.5">
              <SheetTitle
                title={name ? undefined : title}
                translate={translateTitle ? undefined : 'no'}
                className={name && "sr-only"}
              >
                {title}
              </SheetTitle>
              {name && (
                <div {...keepField}>
                  <TitleField
                    {...name}
                    form={id}
                    onEnter={() => {
                      if (savable && !saving) checkForm()?.requestSubmit();
                      else form.current?.closest<HTMLElement>('[role=dialog]')?.focus({ preventScroll: true });
                    }}
                  />
                </div>
              )}
              {description && (
                // 一段文字写不下时截断，全文放进 title；放了按钮的一行自己管宽度，截断会切掉焦点框。
                // 右上角的按钮只挡住标题那一行，这一行在它们下面，可以写到最右边。
                <SheetDescription
                  title={plainText(description)}
                  className={cn("-mr-27 max-sm:-mr-29", plainText(description) !== undefined && "truncate")}
                >
                  {description}
                </SheetDescription>
              )}
            </div>
          </SheetHeader>
          {/* 又点回来接着改，就当没问过。 */}
          <SheetBody ref={body} {...keepField}>
            {inner && <div className={cn(turned && "cb-turn")}>{inner.content}</div>}
            <form
              ref={form}
              id={id}
              hidden={deeper}
              className={cn("space-y-6", turned && "cb-turn cb-turn-back")}
              onSubmit={(e) => {
                e.preventDefault();
                if (saving) return;
                next.current = leaving?.next ? { go: leaving.next, session: getAuthSession() } : undefined;
                onSave?.({ leaving: leaving !== null });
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
          {/* 没有要存的就不占这一行，有了改动再从底下升上来。只是关上的话，右上角和返回手势都行。 */}
          <AnimatePresence initial={false}>
            {(savable || footer || footerStart) && (
              <motion.div
                initial={{ height: 0 }}
                animate={{ height: "auto" }}
                exit={{ height: 0 }}
                transition={still ? { duration: 0 } : { duration: 0.35, ease: CORBEL_CALM }}
                className="mt-auto shrink-0 overflow-hidden"
              >
                <SheetFooter inert={leaving !== null} className="flex-row flex-wrap justify-end max-sm:[&>*]:grow">
                  {footerStart && <div className="mr-auto max-sm:!grow-0">{footerStart}</div>}
                  {savable && (
                    <>
                      <Button variant="ghost" onClick={onClose}>取消</Button>
                      <Button
                        ref={saveButton}
                        type="submit"
                        form={id}
                        disabled={saving}
                        onClick={(event) => {
                          if (inner && !checkForm()) event.preventDefault();
                        }}
                      >
                        {saving ? savingLabel : (saveLabel ?? "保存更改")}
                      </Button>
                    </>
                  )}
                  {footer}
                </SheetFooter>
              </motion.div>
            )}
          </AnimatePresence>
          <LeaveBar
            asking={leaving !== null && shell.present}
            onSave={onSave && saveThenGo}
            onDiscard={leaving?.next ?? onClose}
            onStay={stay}
          />
        </SheetContent>
      </Sheet>
    </InnerDrawers>
  );
  return <EditorLeave value={leaveEditor}>{panel}</EditorLeave>;
}
/**
 * 进到第二层时从头看起，回来时停在原来的位置，焦点也跟着走。返回有没有换过层，换过才放动画。
 */
function useInnerTurn(deeper: boolean, body: { current: HTMLElement | null }) {
  const [at, setAt] = useState({ deeper, turned: false });
  if (at.deeper !== deeper) setAt({ deeper, turned: true });
  const before = useRef({ deeper, top: 0, field: null as Element | null });
  useLayoutEffect(() => {
    const { current: last } = before;
    const { current: scroller } = body;
    if (last.deeper === deeper || !scroller) return;
    const inside = scroller.contains(document.activeElement);
    if (deeper) {
      before.current = { deeper, top: last.top, field: inside ? document.activeElement : null };
      scroller.scrollTop = 0;
      if (inside) scroller.querySelector<HTMLElement>('[data-inner-back]')?.focus({ preventScroll: true });
    } else {
      before.current = { deeper, top: 0, field: null };
      scroller.scrollTop = last.top;
      if (last.field instanceof HTMLElement) last.field.focus({ preventScroll: true });
    }
  }, [deeper, body]);
  // 换层以后滚动位置已经变了，平时就记着。
  useEffect(() => {
    const { current: scroller } = body;
    if (!scroller || deeper) return;
    const remember = () => {
      before.current.top = scroller.scrollTop;
    };
    scroller.addEventListener('scroll', remember, { passive: true });
    return () => scroller.removeEventListener('scroll', remember);
  }, [deeper, body]);
  return at.turned;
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
export type ListStatus = "loading" | "error" | "ready";
export function listStatus(...resources: { data: unknown; error: unknown }[]): ListStatus {
  const missing = resources.filter((resource) => !resource.data);
  if (missing.length === 0) return "ready";
  return missing.some((resource) => resource.error) ? "error" : "loading";
}
