import { useId, useRef, useState, type CSSProperties } from 'react';
import { Link } from 'react-router-dom';
import { Ellipsis, GripVertical, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { RowFailure, type Failure } from '@/components/shared/RowFailure';
import { cn } from '@/lib/utils';
import { ChannelDetails, type TokenOption } from './ChannelDetails';
import {
  channelName,
  channelStatus,
  percentOf,
  type RouteChannel,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';
import type { Adjust } from './TierSplit';
import { siteBeside } from '../../../../domain/connectionLabel';
import { editConnectionPath } from '../management/siteSetup';

/** 编辑路由时的一条通道。前面的灯和分流条上那一段同样深浅。 */
export function ChannelRow({
  route,
  channel,
  connection,
  shortName,
  share,
  level,
  standby,
  grab,
  failure,
  weighted,
  tier,
  tiers,
  extensible,
  locked,
  dragging,
  active,
  onActive,
  open = false,
  onOpenChange,
  onPatch,
  onTierChange,
  tokens,
  onRemove,
  onEnableConnection,
  onExcludeModel,
}: {
  route: RouteItem;
  channel: RouteChannel;
  connection: RouteConnection | undefined;
  /** 分流条上写的名字。同一个连接只有一条通道时就是连接名。 */
  shortName: string;
  /** 写出来的占比，0 到 100。还不知道时是 null，分不到时不传。 */
  share?: number | null;
  /** 灯的深浅，占得越多越深。 */
  level: number;
  /** 在备用的一档里，现在还用不上。 */
  standby: boolean;
  /** 开始改占比时调用。不能改时不传。 */
  grab?: () => Adjust;
  /** 连接没有启用成功的原因。 */
  failure?: Failure;
  /** 权重是否起作用：同一档里至少有两条通道时才需要。 */
  weighted: boolean;
  /** 在第几档，从 0 开始。 */
  tier: number;
  /** 可以放进的档数，含“新的一档”；不能分档时是 0。 */
  tiers: number;
  /** 最后一档是不是还没有通道的新档。 */
  extensible: boolean;
  /** 合并路由的通道在来源路由里维护，这里只展示。 */
  locked: boolean;
  dragging: boolean;
  /** 指着分流条上的这一段。 */
  active: boolean;
  onActive: (active: boolean) => void;
  /** 详情是否展开。换档会重新挂载这一行，所以由外面保存。 */
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
  onPatch: (value: Partial<RouteChannel>) => void;
  onTierChange: (tier: number) => void;
  /** 可以换用的令牌。 */
  tokens: TokenOption[];
  onRemove: () => void;
  onEnableConnection: () => void;
  onExcludeModel?: () => void;
}) {
  const detailsId = useId();
  const pressed = useRef<{ x: number; y: number } | null>(null);
  const expand = useRef<HTMLButtonElement>(null);
  const name = connection ? channelName(route, connection) : '连接已移除';
  /** 名字里没有写的令牌、模型和站点。 */
  const more =
    connection &&
    [name.slice(shortName.length).trim(), siteBeside(connection.name, connection.site)].filter(Boolean).join('  ');
  const { state, status } = channelStatus(route, channel, connection);
  // 停用的看开关就知道，没有开关时才写出来。
  const word = state === 'on' || (status === '已停用' && !locked) ? '' : status;
  // 最后一项是还不存在的那一档；每条通道已经各占一档时没有这一项。
  const lastTier = extensible ? tiers - 1 : -1;
  return (
    <div
      data-active={active || undefined}
      onPointerEnter={({ pointerType }) => pointerType !== 'touch' && onActive(true)}
      onPointerLeave={() => onActive(false)}
      className={cn('cb-line group/line px-3', dragging && 'bg-transparent')}
    >
      {!locked && tiers > 0 && (
        <GripVertical
          aria-hidden="true"
          data-quiet
          className="cb-reveal cb-faint pointer-events-none absolute top-5 left-0 size-3 [@media(hover:none)]:hidden"
        />
      )}
      <div className="flex min-h-13 items-center gap-3 py-1.5">
        <span aria-hidden="true" className="flex w-1.5 shrink-0 justify-center">
          <i
            data-state={state}
            data-thin={standby || undefined}
            style={{ '--level': level } as CSSProperties}
            className="cb-mix-lamp h-5 rounded-full"
          />
        </span>
        <div className={cn('min-w-0 flex-1', !channel.on && 'opacity-55')}>
          {/* 按住可以拖动，点一下展开详情。 */}
          <button
            ref={expand}
            type="button"
            data-line-main
            data-drag-through
            aria-expanded={open}
            aria-controls={detailsId}
            onPointerDown={(event) => {
              pressed.current = { x: event.clientX, y: event.clientY };
            }}
            onClick={(event) => {
              const start = pressed.current;
              pressed.current = null;
              if (start && Math.hypot(event.clientX - start.x, event.clientY - start.y) >= 5) return;
              onOpenChange?.(!open);
            }}
            className="block w-full cursor-[inherit] text-left text-sm leading-5 font-semibold outline-none"
          >
            <span title={name} translate={connection ? 'no' : undefined} className="block truncate">
              {shortName || name}
            </span>
          </button>
          {failure ? (
            <div data-no-drag className="relative z-[1]">
              <RowFailure failure={failure} className="leading-5" />
            </div>
          ) : (
            (weighted || more || word) && (
              <div className="cb-faint flex min-w-0 items-center gap-2.5 text-xs leading-5">
                {weighted && channel.on && (
                  <label className="flex shrink-0 cursor-text items-center">
                    权重
                    {locked ? (
                      <span className="ml-1 tabular-nums">{channel.weight}</span>
                    ) : (
                      <InlineNumber
                        label={`${name} 权重`}
                        value={channel.weight}
                        min={0}
                        max={999_999}
                        onWrite={(weight) => onPatch({ weight })}
                        className="cb-type ml-0.5 rounded-md [@media(hover:none)]:ml-1.5"
                      />
                    )}
                  </label>
                )}
                {word && (
                  <span
                    title={status}
                    className={cn(
                      'max-w-[70%] shrink-0 truncate font-medium',
                      state === 'error' && 'text-[var(--cb-down)]',
                      state === 'warn' && 'text-[var(--cb-warn)]',
                    )}
                  >
                    {word}
                  </span>
                )}
                {more && (
                  <span translate="no" title={more} className="truncate whitespace-pre">
                    {more}
                  </span>
                )}
              </div>
            )
          )}
        </div>
        {connection && state === 'error' ? (
          // 在新标签页打开，这里没保存的修改不会丢。
          <Button asChild size="xs" variant="secondary">
            <Link to={editConnectionPath(connection.accountId)} target="_blank">
              更新凭据
            </Link>
          </Button>
        ) : (
          connection?.status === 'disabled' && (
            <Button
              size="xs"
              variant="secondary"
              onClick={() => {
                // 按钮随后就没有了，焦点先移到这一行。
                expand.current?.focus();
                onEnableConnection();
              }}
            >
              启用连接
            </Button>
          )
        )}
        {share !== undefined &&
          (grab && share !== null ? (
            <ShareInput id={channel.id} name={name} share={share} faint={standby} grab={grab} />
          ) : (
            <span
              title="分到的请求"
              className={cn(
                'cb-mix-number px-2 text-control tabular-nums',
                (standby || share === null) && 'cb-faint',
                locked && 'pr-0',
              )}
            >
              {share === null ? '–' : percentOf(share)}
            </span>
          ))}
        {!locked && (
          <div className="flex items-center gap-1.5">
            <Switch
              size="sm"
              aria-label={`启用通道 ${name}`}
              checked={channel.on}
              onCheckedChange={(on) => onPatch({ on })}
            />
            <DropdownMenu>
              <DropdownMenuTrigger>
                <Button
                  size="icon-xs"
                  variant="ghost"
                  data-tier-menu
                  aria-label={`更多操作 ${name}`}
                  className="cb-reveal -mr-1.5"
                >
                  <Ellipsis className="size-4" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {tiers > 1 && (
                  <>
                    <DropdownMenuRadioGroup value={tier} onValueChange={(next: number) => onTierChange(next)}>
                      <DropdownMenuLabel>优先级</DropdownMenuLabel>
                      {Array.from({ length: tiers }, (_, index) => (
                        <DropdownMenuRadioItem key={index} value={index} closeOnClick>
                          P{index}
                          {index === lastTier && <span className="cb-faint text-xs">新的一档</span>}
                        </DropdownMenuRadioItem>
                      ))}
                    </DropdownMenuRadioGroup>
                    <DropdownMenuSeparator />
                  </>
                )}
                <DropdownMenuItem onClick={() => onRemove()}>
                  <X />
                  移除通道
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        )}
      </div>
      <div id={detailsId}>
        {open && (
          <ChannelDetails
            route={route}
            channel={channel}
            connection={connection}
            locked={locked}
            tokens={tokens}
            onTokenChange={(tokenId) => onPatch({ tokenId })}
            onExcludeModel={onExcludeModel}
          />
        )}
      </div>
    </div>
  );
}

/** 占比也能直接写数字，上面的分流条跟着变。 */
function ShareInput({
  id,
  name,
  share,
  faint,
  grab,
}: {
  id: string;
  name: string;
  share: number;
  faint: boolean;
  grab: () => Adjust;
}) {
  const adjust = useRef<Adjust | null>(null);
  return (
    <label
      title="分到的请求"
      className={cn(
        'cb-type cb-mix-number flex h-8 cursor-text items-center justify-end px-2 text-control',
        faint && 'cb-faint',
      )}
    >
      <InlineNumber
        label={`${name} 占比`}
        value={Math.max(1, Math.round(share))}
        idle={share < 1 ? '<1' : undefined}
        min={1}
        max={99}
        onStart={() => {
          adjust.current = grab();
        }}
        onWrite={(percent) => adjust.current?.(new Map([[id, percent]]))}
        room={0}
      />
      %
    </label>
  );
}

/** 行里直接改的整数，平时就是一段文字。上下方向键加减一，按住 Shift 加减十。 */
function InlineNumber({
  label,
  value,
  idle,
  min,
  max,
  room = 4,
  onStart,
  onWrite,
  className,
}: {
  label: string;
  value: number;
  /** 没有在改的时候显示的文字，不传就是数字本身。 */
  idle?: string;
  min: number;
  max: number;
  /** 数字左右各留多少像素。 */
  room?: number;
  onStart?: () => void;
  onWrite: (value: number) => void;
  className?: string;
}) {
  const [typed, setTyped] = useState<string | null>(null);
  const text = typed ?? idle ?? String(value);
  const write = (next: number) => onWrite(Math.min(max, Math.max(min, next)));
  return (
    <span
      // 按位数留宽度，看起来和普通文字一样。
      style={{ width: `calc(${text.length}ch + ${room * 2}px)` }}
      className={cn('cb-number', className)}
    >
      <input
        type="text"
        inputMode="numeric"
        role="spinbutton"
        autoComplete="off"
        aria-label={label}
        aria-valuemin={min}
        aria-valuemax={max}
        aria-valuenow={value}
        value={text}
        onFocus={({ currentTarget }) => {
          onStart?.();
          setTyped(String(value));
          requestAnimationFrame(() => currentTarget.select());
        }}
        onBlur={() => setTyped(null)}
        onChange={({ target }) => {
          const digits = target.value.replace(/\D/g, '').slice(0, String(max).length);
          setTyped(digits);
          if (digits && Number(digits) >= min) write(Number(digits));
        }}
        onKeyDown={(event) => {
          // 回车只表示这一格填好了，不保存整条路由。
          if (event.key === 'Enter') event.preventDefault();
          const step = { ArrowUp: 1, ArrowDown: -1 }[event.key];
          if (!step) return;
          event.preventDefault();
          const next = Math.min(max, Math.max(min, (Number(typed) || value) + step * (event.shiftKey ? 10 : 1)));
          setTyped(String(next));
          write(next);
        }}
      />
    </span>
  );
}
