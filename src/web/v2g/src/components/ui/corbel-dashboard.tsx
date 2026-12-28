import { Button } from './button';
import {
  useEffect,
  useId,
  useRef,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import {
  MotionConfig,
  animate,
  motion,
  useMotionValue,
  useReducedMotion,
  useTransform,
} from "motion/react";
import { Info } from "lucide-react";
import { Popover, PopoverContent, PopoverTrigger } from "./popover";
import { formatCompactNumber, formatInteger } from '../../../../domain/displayFormat';
import { cn } from "@/lib/utils";
import { useI18n } from '../../../../i18n';

/* =========================================================================
 * Corbel Dashboard UI Primitives（适配 Metapi v2g）
 * 仅保留容器、动效与控制原语；所有数据图表全部由 Liquid Charts 驱动。
 * ========================================================================= */

export type CorbelPalette = "mono" | "pastel" | "ocean" | "sage";
export type CorbelTheme = "light" | "dark";

/** 动效曲线：迅速到达、从容落位，无过冲回弹 */
export const CORBEL_EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];
export const CORBEL_IN_OUT: [number, number, number, number] = [
  0.65, 0, 0.35, 1,
];
export const CORBEL_CALM: [number, number, number, number] = [0.22, 1, 0.36, 1];

/** Corbel 容器：统一包裹 reduced-motion 策略与令牌作用域 */
export function CorbelSurface({
  palette,
  theme,
  className,
  children,
}: {
  palette?: CorbelPalette;
  theme?: CorbelTheme;
  className?: string;
  children: ReactNode;
}) {
  return (
    <MotionConfig reducedMotion="user">
      <div
        data-cb-palette={palette}
        data-cb-theme={theme}
        className={cn("cb relative min-w-0", className)}
      >
        {children}
      </div>
    </MotionConfig>
  );
}

/** 丝滑滚动计数文本 */
export function CorbelCount({
  value,
  format,
  duration = 1.1,
  delay = 0,
  className,
}: {
  value: number;
  format: (n: number) => string;
  duration?: number;
  delay?: number;
  className?: string;
}) {
  const { t } = useI18n();
  const reduce = useReducedMotion();
  const safeValue = Number.isFinite(value) ? value : 0;
  const mv = useMotionValue(reduce ? safeValue : 0);
  const text = useTransform(mv, (v) => t(format(v)));

  useEffect(() => {
    if (reduce) {
      mv.set(safeValue);
      return;
    }
    const ctrl = animate(mv, safeValue, {
      duration,
      delay,
      ease: [0.33, 1, 0.68, 1],
    });
    return () => ctrl.stop();
  }, [safeValue, duration, delay, reduce, mv]);

  return <motion.span translate="no" className={className}>{text}</motion.span>;
}

/** 说明图标。悬停、点按和键盘都能打开，手机上没有悬停也能看。 */
export function CorbelInfoDot({ text }: { text: string }) {
  const { t } = useI18n();
  return (
    <Popover>
      <PopoverTrigger
        openOnHover
        delay={150}
        aria-label={t("说明")}
        className="cb-faint relative inline-grid size-5 cursor-help place-items-center rounded-full after:absolute after:-inset-2.5 after:content-[''] outline-none hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring"
      >
        <Info size={14} aria-hidden="true" />
      </PopoverTrigger>
      <PopoverContent side="top" className="text-xs leading-relaxed font-normal">
        {text}
      </PopoverContent>
    </Popover>
  );
}

/** 分段选择器。选中的底片滑到新的一段。 */
export function CorbelSegmented<T extends string>({
  items,
  value,
  onChange,
  label,
  small = false,
  tabs = false,
  fit = false,
  counts,
  className,
}: {
  items: readonly { id: T; label: string }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  small?: boolean;
  tabs?: boolean;
  /** 每一段按文字的长短，不等宽。各段文字长短差很多时更省地方。 */
  fit?: boolean;
  counts?: Partial<Record<T, number>>;
  className?: string;
}) {
  const { t } = useI18n();
  const pill = useId();
  const idx = Math.max(
    0,
    items.findIndex((item) => item.id === value),
  );

  const groupRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (tabs) groupRef.current?.querySelector<HTMLButtonElement>('[aria-selected="true"]')?.scrollIntoView?.({ block: "nearest", inline: "nearest" });
  }, [tabs, value, t]);

  const handleKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (e.nativeEvent.isComposing || e.keyCode === 229) return;
    if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
    e.preventDefault();
    const nextIndex =
      (idx + (e.key === "ArrowRight" ? 1 : items.length - 1)) % items.length;
    const next = items[nextIndex];
    if (!next) return;
    onChange(next.id);
    e.currentTarget.querySelectorAll("button")[nextIndex]?.focus();
  };

  return (
    <div
      ref={groupRef}
      role={tabs ? "tablist" : "group"}
      aria-label={label}
      onKeyDown={handleKeyDown}
      className={cn(
        "cb-well relative inline-grid grid-flow-col rounded-full p-0.5",
        fit ? "auto-cols-auto" : "auto-cols-fr",
        className,
      )}
    >
      {items.map((item) => {
        const active = item.id === value;
        const count = counts?.[item.id];
        return (
          <Button
            key={item.id}
            variant="ghost"
            size={small ? 'xs' : 'sm'}
            type="button"
            role={tabs ? "tab" : undefined}
            aria-selected={tabs ? active : undefined}
            aria-pressed={tabs ? undefined : active}
            tabIndex={tabs && !active ? -1 : 0}
            onClick={(event) => {
              onChange(item.id);
              if (tabs) event.currentTarget.scrollIntoView?.({ block: "nearest", inline: "nearest" });
            }}
            className={cn(
              "relative z-[1] inline-flex cursor-pointer items-center justify-center gap-1.5 whitespace-nowrap rounded-full font-semibold transition-colors",
              "hover:bg-transparent active:scale-100",
              active
                ? "text-[var(--cb-text)]"
                : "text-[var(--cb-muted)] hover:text-[var(--cb-text)]",
            )}
          >
            {active && (
              <motion.span
                aria-hidden="true"
                layoutId={pill}
                layoutDependency={value}
                className="absolute inset-0 -z-10 bg-[var(--cb-glass-3)] shadow-[0_2px_8px_rgba(20,40,56,.1)] dark:bg-white/15"
                style={{ borderRadius: 999 }}
                transition={{ duration: 0.45, ease: CORBEL_EXPO }}
              />
            )}
            {t(item.label)}
            {count !== undefined && (
              <span
                title={formatInteger(count)}
                className={cn(
                  "min-w-5 shrink-0 rounded-full px-1.5 text-center text-xs font-semibold leading-[18px] transition-colors",
                  active
                    ? "bg-[var(--cb-primary-soft)] text-[var(--cb-primary-ink)]"
                    : "cb-well cb-muted",
                )}
              >
                {formatCompactNumber(count)}
              </span>
            )}
          </Button>
        );
      })}
    </div>
  );
}

/** 字符遮罩升起标题（中英文通用）。标题换了以后，只有不一样的字重新升起。 */
/** 能换行的小段：英文整词一段，中文一个字一段。 */
const WORD = /(\p{Script=Han}|[^\s\p{Script=Han}]+)(\s*)/gu;

export function CorbelRiseTitle({
  text,
  className,
  delay = 0,
  live = false,
}: {
  text: string;
  className?: string;
  /** 晚几秒再升起。很快就会换掉的标题不必先出现一次。 */
  delay?: number;
  /** 标题说的是现在的情况，变了要念出来。 */
  live?: boolean;
}) {
  const { t } = useI18n();
  const title = t(text);
  return (
    <h1
      translate="no"
      className={cn(
        "text-2xl font-semibold leading-[1.16] tracking-[-0.025em] text-[var(--cb-text)] sm:text-title",
        className,
      )}
    >
      <span className="sr-only" aria-live={live ? "polite" : undefined}>{title}</span>
      <span aria-hidden="true" className="inline-flex flex-wrap items-baseline tabular-nums">
        {[...title.matchAll(WORD)].map(({ 1: word, 2: space, index = 0 }, order) => (
          <span key={order} className={cn("inline-flex", space && "pr-[0.28em]")}>
            {[...word].map((ch, at) => (
              <span
                key={`${at}${ch}`}
                className="-mb-[0.12em] inline-block overflow-hidden pb-[0.12em] align-top"
              >
                <motion.span
                  className="inline-block"
                  initial={{ y: "105%" }}
                  animate={{ y: 0 }}
                  transition={{
                    duration: 0.5,
                    ease: CORBEL_EXPO,
                    delay: delay + Math.min(index + at, 18) * 0.014,
                  }}
                >
                  {ch}
                </motion.span>
              </span>
            ))}
          </span>
        ))}
      </span>
    </h1>
  );
}

/** 按阅读顺序渐次落位的卡片容器 */
export function CorbelLand({
  index = 0,
  className,
  children,
  as = "section",
  label,
}: {
  index?: number;
  className?: string;
  children: ReactNode;
  as?: "section" | "div";
  label?: string;
}) {
  const Comp = as === "section" ? motion.section : motion.div;
  return (
    <Comp
      aria-label={label}
      className={className}
      initial={{ opacity: 0, y: 22, scale: 0.988 }}
      animate={{ opacity: 1, y: 0, scale: 1 }}
      transition={{
        duration: 0.8,
        ease: CORBEL_EXPO,
        delay: 0.04 + index * 0.065,
      }}
    >
      {children}
    </Comp>
  );
}
