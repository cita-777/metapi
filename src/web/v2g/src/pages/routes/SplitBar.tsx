import { useState, type CSSProperties } from 'react';
import { cn } from '@/lib/utils';
import { idleWord, percentOf, type SplitPart } from './routePresentation';

/** 占到这个比例才单独写名字，更小的合在一起。 */
const NAMED = 12;

const sum = (parts: readonly SplitPart[], of: 'share' | 'percent') => parts.reduce((total, part) => total + part[of], 0);

/** 分到请求的几条：大的在前，零头放在最后。 */
function arrange(parts: readonly SplitPart[]) {
  const serving = parts.filter(({ share }) => share > 0).sort((left, right) => right.share - left.share);
  const named = serving.filter(({ share }) => share >= NAMED);
  const small = serving.slice(named.length);
  // 只剩一条零头时直接写它，不写“其余 1 条”。
  return small.length === 1 ? { named: serving, small: [] } : { named, small };
}

/** 没有分到请求的几条：出问题的在前，停用的在后。 */
const IDLE_ORDER = { error: 0, warn: 1, on: 2, off: 3 } as const;

/**
 * 一条路由把请求分给了谁。粗线是正在分到请求的通道，长短就是比例；右侧的细线是备用和暂时用不上的。
 * 指到哪一段，上面一行就换成那条通道的详情。
 */
export function SplitBar({
  parts,
  exact = true,
  bare = false,
  className,
}: {
  parts: readonly SplitPart[];
  /** 比例算得准才写数字。稳定优先和匹配规则只看得出多少。 */
  exact?: boolean;
  /** 只画线，不写字。手机上用。 */
  bare?: boolean;
  className?: string;
}) {
  const [active, setActive] = useState<string | null>(null);
  const { named, small } = arrange(parts);
  const alone = named.length + small.length === 1;
  const idle = parts
    .filter(({ share }) => share === 0)
    .sort((left, right) => IDLE_ORDER[left.state] - IDLE_ORDER[right.state]);
  const most = named[0]?.share ?? small[0]?.share ?? 1;
  const reading = bare ? undefined : parts.find(({ id }) => id === active);

  const lamp = (part: SplitPart, thin = false) => (
    <span
      key={part.id}
      data-state={part.state}
      data-thin={thin || undefined}
      data-quiet={(reading && reading !== part) || undefined}
      onPointerEnter={(event) => event.pointerType !== 'touch' && setActive(part.id)}
      style={thin ? undefined : ({ flexGrow: part.share, '--level': 0.42 + 0.58 * (part.share / most) } as CSSProperties)}
      className="cb-split"
    />
  );

  return (
    <span
      aria-hidden="true"
      onPointerLeave={() => setActive(null)}
      className={cn('relative flex min-w-0 text-xs', bare ? 'gap-3' : 'z-[1] gap-5', className)}
    >
      <span className="flex min-w-0 flex-1 gap-[3px]">
        {named.map((part) => (
          <span key={part.id} style={{ flexGrow: part.share }} className="cb-split-part @container/part">
            {!bare && (
              <Label name={part.name} percent={exact && !alone ? part.percent : undefined} hidden={Boolean(reading)} />
            )}
            {/* 只有一条通道就谈不上分，画一盏短的灯。 */}
            <span className={cn('flex h-5 items-center', alone && 'w-7')}>{lamp(part)}</span>
          </span>
        ))}
        {small.length > 0 && (
          <span style={{ flexGrow: sum(small, 'share') }} className="cb-split-part @container/part">
            {!bare && (
              <Label
                own
                name={named.length > 0 ? `其余 ${small.length} 条` : `${small.length} 条通道`}
                brief={named.length > 0 ? `+${small.length}` : undefined}
                percent={exact && named.length > 0 ? sum(small, 'percent') : undefined}
                hidden={Boolean(reading)}
              />
            )}
            <span className="flex h-5 items-center gap-[2px]">{small.map((part) => lamp(part))}</span>
          </span>
        )}
      </span>
      {(!bare || idle.length > 0) && (
        <span className={bare ? 'w-16 shrink-0' : 'w-30 shrink-0 @max-3xl/paper:w-22'}>
          {!bare && <IdleLabel idle={idle} hidden={Boolean(reading)} />}
          <span className="flex h-5 items-center gap-[3px]">{idle.map((part) => lamp(part, true))}</span>
        </span>
      )}
      {reading && (
        <span className="cb-split-reading absolute inset-x-0 top-0 flex h-5 gap-2.5 overflow-hidden leading-5 whitespace-nowrap">
          <span translate="no" className="font-semibold">
            {reading.name}
          </span>
          {reading.share > 0 && exact && !alone && (
            <span className="font-semibold tabular-nums">{percentOf(reading.percent)}</span>
          )}
          {/* 正在分到请求的不用再说可用。 */}
          {!(reading.share > 0 && reading.state === 'on') && (
            <span className="cb-muted">{reading.state === 'on' ? '备用' : reading.status}</span>
          )}
          <span className="cb-faint tabular-nums">{`P${reading.tier}`}</span>
          <span className="cb-faint tabular-nums">{`权重 ${reading.weight}`}</span>
          {reading.more && (
            <span translate="no" className="cb-faint truncate">
              {reading.more}
            </span>
          )}
        </span>
      )}
    </span>
  );
}

/** 线上面的一行字：名字放不下就整个不写，只留比例；比例也放不下就都不写。 */
function Label({
  name,
  brief,
  percent,
  own = false,
  hidden,
}: {
  name: string;
  /** 窄的时候的短写法。 */
  brief?: string;
  percent?: number;
  /** 界面自己的文字，要翻译。 */
  own?: boolean;
  hidden: boolean;
}) {
  return (
    <span data-hidden={hidden || undefined} className="cb-split-label leading-5">
      <span translate={own ? undefined : 'no'} className={cn('cb-muted cb-split-name', brief && '@max-[6.5rem]/part:hidden')}>
        {name}
      </span>
      {brief && <span className="cb-muted tabular-nums @[6.5rem]/part:hidden">{brief}</span>}
      {percent !== undefined && <span className="font-semibold tabular-nums">{percentOf(percent)}</span>}
    </span>
  );
}

/** 没有分到请求的写在右侧：先写原因，再写是谁。 */
function IdleLabel({ idle, hidden }: { idle: readonly SplitPart[]; hidden: boolean }) {
  const first = idle[0];
  if (!first) return null;
  const word = idleWord(first);
  const same = idle.filter((part) => part.state === first.state);
  return (
    <span data-hidden={hidden || undefined} className="cb-split-idle cb-faint block h-5 truncate leading-5">
      <span
        className={cn(
          first.state === 'warn' && 'font-medium text-[var(--cb-warn)]',
          first.state === 'error' && 'font-medium text-[var(--cb-down)]',
        )}
      >
        {word}
      </span>{' '}
      {same.length === 1 ? (
        <span translate="no">{first.name}</span>
      ) : (
        <span className="tabular-nums">{`×${same.length}`}</span>
      )}
    </span>
  );
}
