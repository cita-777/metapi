import { Button } from './button';
import {
  useEffect,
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

/** 变化幅度徽章（正增绿、负降红、零值中性） */
export function CorbelDelta({
  value,
  points = false,
  invert = false,
  neutral = false,
  label,
}: {
  value: number;
  points?: boolean;
  invert?: boolean;
  neutral?: boolean;
  label?: string;
}) {
  const safe = Number.isFinite(value) ? value : 0;
  const isNeutral = neutral || (!label && Math.abs(safe) < 0.0005);
  const isDown = !isNeutral && (invert ? safe > 0 : safe < 0);
  const text =
    label ??
    (isNeutral
      ? "持平"
      : points
        ? `${Math.abs(safe).toFixed(1)} pt`
        : `${Math.abs(safe * 100).toFixed(1)}%`);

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
      <span className="sr-only">
        {isNeutral ? "" : isDown ? "下降 " : "上升 "}
      </span>
      {text}
    </span>
  );
}

/** 轻量信息提示图标 */
export function CorbelInfoDot({ text }: { text: string }) {
  return (
    <span
      className="cb-faint inline-grid cursor-help place-items-center rounded-full"
      tabIndex={0}
      role="note"
      aria-label={text}
      title={text}
    >
      <Info size={14} aria-hidden="true" />
    </span>
  );
}

/** 等宽滑块分段选择器（纯 x 位移，无变形缩放） */
export function CorbelSegmented<T extends string>({
  items,
  value,
  onChange,
  label,
  small = false,
  tabs = false,
  counts,
  className,
}: {
  items: readonly { id: T; label: string }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  small?: boolean;
  tabs?: boolean;
  counts?: Partial<Record<T, number>>;
  className?: string;
}) {
  const { t } = useI18n();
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
        "cb-well relative inline-grid auto-cols-fr grid-flow-col rounded-full p-0.5",
        className,
      )}
    >
      <span
        className="pointer-events-none absolute inset-y-0.5 left-0.5"
        style={{ width: `calc((100% - 4px) / ${Math.max(1, items.length)})` }}
        aria-hidden="true"
      >
        <motion.span
          className="block h-full rounded-full bg-[var(--cb-glass-3)] shadow-[0_2px_8px_rgba(20,40,56,.1)] dark:bg-white/15"
          initial={false}
          animate={{ x: `${idx * 100}%` }}
          transition={{ duration: 0.45, ease: CORBEL_EXPO }}
        />
      </span>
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
            {t(item.label)}
            {count !== undefined && (
              <span
                title={formatInteger(count)}
                className={cn(
                  "min-w-5 shrink-0 rounded-full px-1.5 text-center text-xs font-semibold leading-[18px] transition-colors",
                  active
                    ? "bg-[var(--cb-primary-soft)] text-[var(--cb-primary-ink)]"
                    : "cb-well cb-faint",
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

/** 滚轮数字里程表 */
export function CorbelOdometer({ value }: { value: string }) {
  const { t } = useI18n();
  const chars = [...t(value)];
  return (
    <span
      translate="no"
      className="inline-flex h-[1.3em] overflow-hidden leading-[1.3]"
      aria-hidden="true"
    >
      {chars.map((ch, i) =>
        /\d/.test(ch) ? (
          <span
            key={chars.length - i}
            className="inline-block h-[1.3em] w-[0.62em] overflow-hidden text-center"
          >
            <motion.span
              className="flex flex-col"
              initial={false}
              animate={{ y: `${-Number(ch) * 1.3}em` }}
              transition={{ duration: 0.85, ease: CORBEL_EXPO }}
            >
              {"0123456789".split("").map((digit) => (
                <span key={digit} className="h-[1.3em]">
                  {digit}
                </span>
              ))}
            </motion.span>
          </span>
        ) : (
          <span key={`s-${chars.length - i}`}>{ch}</span>
        ),
      )}
    </span>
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

/** 四色核心指标瓦片（内部微型图由 Liquid Charts 驱动） */
export function CorbelKpiTile({
  index,
  tone,
  label,
  tip,
  value,
  format,
  delta,
  valueTitle,
  deltaLabel,
  deltaPoints,
  deltaInvert,
  deltaNeutral,
  compareText,
  moreLabel,
  onMore,
  children,
}: {
  index: number;
  tone: CorbelTileTone;
  label: string;
  tip: string;
  value: number;
  format: (n: number) => string;
  delta?: number;
  valueTitle?: string;
  deltaLabel?: string;
  deltaPoints?: boolean;
  deltaInvert?: boolean;
  deltaNeutral?: boolean;
  compareText: string;
  moreLabel: string;
  onMore: () => void;
  children: ReactNode;
}) {
  return (
    <motion.article
      className={cn(
        "cb-tile grid min-w-0 grid-cols-1 gap-3 px-5 pb-4 pt-[18px] max-sm:gap-2 max-sm:p-3.5",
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
      <h2 className="cb-muted flex items-center gap-1.5 text-control font-semibold">
        {label}
        <CorbelInfoDot text={tip} />
      </h2>
      <div className="flex items-end justify-between gap-2.5">
        <div className="grid min-w-min flex-1 gap-2">
          <p title={valueTitle} className="whitespace-nowrap text-2xl font-semibold leading-[1.1] tracking-[-0.025em] max-sm:text-xl">
            <CorbelCount
              value={value}
              format={format}
              duration={1.15}
              delay={0.28}
            />
          </p>
          <p className="cb-faint flex flex-wrap items-center gap-1.5 text-xs">
            {(delta !== undefined || deltaLabel) && (
              <CorbelDelta
                value={delta ?? 0}
                points={deltaPoints}
                invert={deltaInvert}
                neutral={deltaNeutral}
                label={deltaLabel}
              />
            )}
            <span className="min-w-0 leading-relaxed">{compareText}</span>
          </p>
        </div>
        <div className="relative flex h-14 w-[96px] min-w-0 shrink items-center justify-end overflow-hidden max-sm:hidden [&>*]:min-w-0 [&>*]:w-full">
          {children}
        </div>
      </div>
      <Button
        type="button"
        variant="link"
        size="sm"
        onClick={onMore}
        className="h-auto min-h-9 w-full justify-start whitespace-normal rounded-none border-0 border-t border-dashed border-[var(--cb-line-2)] px-0 py-1.5 text-left text-xs text-[var(--cb-muted)]"
      >
        {moreLabel}
      </Button>
    </motion.article>
  );
}
