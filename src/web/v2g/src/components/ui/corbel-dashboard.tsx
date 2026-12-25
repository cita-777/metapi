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
import { ArrowUp, Info } from "lucide-react";
import { Link } from "react-router-dom";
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
export type CorbelTileTone = "sky" | "mint" | "lemon" | "coral";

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

/** 与前一时段相比的变化比例（正增绿、负降红、零值中性） */
export function CorbelDelta({ value }: { value: number }) {
  const isNeutral = Math.abs(value) < 0.0005;
  const isDown = !isNeutral && value < 0;
  return (
    <span
      className={cn(
        "cb-delta",
        isNeutral ? "is-neutral px-2" : isDown ? "is-down" : undefined,
      )}
    >
      {!isNeutral && (
        <ArrowUp size={12} strokeWidth={2.4} aria-hidden="true" />
      )}
      {!isNeutral && (
        <span className="sr-only">{isDown ? "下降 " : "上升 "}</span>
      )}
      {isNeutral ? "持平" : `${Math.abs(value * 100).toFixed(1)}%`}
    </span>
  );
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

/** 字符遮罩升起标题（中英文通用） */
export function CorbelRiseTitle({
  text,
  className,
}: {
  text: string;
  className?: string;
}) {
  const { t } = useI18n();
  const title = t(text);
  const chars = [...title];
  return (
    <h1
      aria-label={title}
      translate="no"
      className={cn(
        "text-2xl font-semibold leading-[1.16] tracking-[-0.025em] text-[var(--cb-text)] sm:text-title",
        className,
      )}
    >
      <span aria-hidden="true" className="inline-flex flex-wrap items-baseline">
        {chars.map((ch, idx) =>
          ch === " " ? (
            <span key={idx} className="w-[0.28em]" />
          ) : (
            <span
              key={idx}
              className="-mb-[0.12em] inline-block overflow-hidden pb-[0.12em] align-top"
            >
              <motion.span
                className="inline-block"
                initial={{ y: "105%" }}
                animate={{ y: 0 }}
                transition={{
                  duration: 0.5,
                  ease: CORBEL_EXPO,
                  delay: Math.min(idx, 18) * 0.014,
                }}
              >
                {ch}
              </motion.span>
            </span>
          ),
        )}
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

/** 四色核心指标瓦片。整块可点，进入对应页面；内部微型图由 Liquid Charts 驱动。 */
export function CorbelKpiTile({
  index,
  tone,
  label,
  to,
  value,
  format,
  exact,
  delta,
  note,
  children,
}: {
  index: number;
  tone: CorbelTileTone;
  label: string;
  to: string;
  value: number;
  format: (n: number) => string;
  /** 悬停时显示的完整数值。 */
  exact?: string;
  /** 和前一天相比的涨跌幅。 */
  delta?: number;
  note?: string;
  children?: ReactNode;
}) {
  return (
    <motion.article
      className={cn(
        "cb-tile relative grid min-w-0 grid-cols-1 content-between gap-3 px-5 py-[18px] max-sm:gap-2 max-sm:p-3.5",
        `cb-${tone}`,
      )}
      initial={{ opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{
        duration: 0.58,
        ease: CORBEL_CALM,
        delay: 0.16 + index * 0.07,
      }}
      whileHover={{ y: -3, transition: { duration: 0.4, ease: CORBEL_CALM } }}
    >
      <h2 className="cb-muted text-control font-semibold">
        <Link
          to={to}
          title={exact}
          className="outline-none after:absolute after:inset-0 after:z-10 after:rounded-[inherit] focus-visible:after:ring-3 focus-visible:after:ring-ring/50"
        >
          {label}
        </Link>
      </h2>
      <div className="flex items-end justify-between gap-2.5">
        <div className="grid min-w-min flex-1 gap-2">
          <p className="whitespace-nowrap text-2xl font-semibold leading-[1.1] tracking-[-0.025em] max-sm:text-xl">
            <CorbelCount
              value={value}
              format={format}
              duration={1.15}
              delay={0.28}
            />
          </p>
          <p className="cb-faint flex min-h-[22px] flex-wrap items-center gap-1.5 text-xs leading-relaxed">
            {delta !== undefined && (
              <span title="比前一天">
                <span className="sr-only">比前一天</span>
                <CorbelDelta value={delta} />
              </span>
            )}
            {note}
          </p>
        </div>
        <div className="flex h-14 w-[96px] min-w-0 shrink items-center justify-end overflow-hidden max-sm:hidden [&>*]:min-w-0 [&>*]:w-full">
          {children}
        </div>
      </div>
    </motion.article>
  );
}
