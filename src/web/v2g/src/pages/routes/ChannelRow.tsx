import { useId, useRef } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input, Switch } from '@/components/ui/controls';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { useSidebar } from '@/components/ui/sidebar';
import { cn } from '@/lib/utils';
import { ChannelDetails, type TokenOption } from './ChannelDetails';
import {
  channelName,
  channelStatus,
  type RouteChannel,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';
import { siteBeside } from '../../../../domain/connectionLabel';
import { editConnectionPath } from '../management/siteSetup';

/** 编辑路由时的一条通道。知道会分到多少请求时，整行的底色就是占比。 */
export function ChannelRow({
  route,
  channel,
  connection,
  share,
  weighted,
  tier,
  tiers,
  extensible,
  locked,
  dragging,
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
  /** 分到的请求占比，0 到 100；还不知道时不传。 */
  share?: number;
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
  const { isNarrow } = useSidebar();
  const name = connection ? channelName(route, connection) : '连接已移除';
  const site = connection && siteBeside(name, connection.site);
  const { state, status } = channelStatus(route, channel, connection);
  const weight = !locked && channel.on && weighted && (
    <label className="flex h-8 shrink-0 cursor-text items-center rounded-[10px] bg-[var(--cb-well)] pr-1 pl-2.5 text-xs focus-within:ring-2 focus-within:ring-ring/40">
      <span className="cb-muted">权重</span>
      <Input
        type="number"
        min={0}
        aria-label={`${name} 权重`}
        value={channel.weight}
        onChange={(event) => {
          const parsed = Number(event.target.value);
          onPatch({ weight: Number.isFinite(parsed) && parsed >= 0 ? parsed : 0 });
        }}
        // 回车只表示这一格填好了，不保存整条路由。
        onKeyDown={(event) => {
          if (event.key === 'Enter') event.preventDefault();
        }}
        // 按位数加宽，长权重也能完整显示。
        style={{ width: `calc(${Math.max(2, String(channel.weight).length)}ch + 1rem)` }}
        className="h-8 border-0! bg-transparent! px-1.5 text-center text-xs font-semibold tabular-nums ring-0! [appearance:textfield] md:text-xs [&::-webkit-inner-spin-button]:appearance-none"
      />
    </label>
  );
  // 最后一项是还不存在的那一档；每条通道已经各占一档时没有这一项。
  const lastTier = extensible ? tiers - 1 : -1;
  const priority = !locked && tiers > 1 && (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button
          size="xs"
          variant="ghost"
          data-tier-menu
          aria-label={`${name} 优先级 P${tier}`}
          className="shrink-0 gap-0.5 bg-[var(--cb-well)] pr-1.5 pl-2.5 tabular-nums"
        >
          P{tier}
          <ChevronDown className="size-3 opacity-60" />
        </Button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end">
        <DropdownMenuRadioGroup value={tier} onValueChange={(next: number) => onTierChange(next)}>
          {Array.from({ length: tiers }, (_, index) => (
            <DropdownMenuRadioItem key={index} value={index} closeOnClick>
              P{index}
              {index === lastTier && <span className="cb-faint text-xs">新的一档</span>}
            </DropdownMenuRadioItem>
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuContent>
    </DropdownMenu>
  );
  return (
    <div
      className={cn(
        'relative overflow-hidden rounded-[14px] bg-[var(--cb-surface)] shadow-[inset_0_0_0_1px_var(--cb-line)]',
        dragging && 'bg-[var(--cb-float)]',
      )}
    >
      {share !== undefined && share > 0 && (
        <span
          aria-hidden="true"
          style={{ width: `${share}%` }}
          className="absolute inset-y-0 left-0 bg-[var(--cb-well)] transition-[width] duration-500 ease-out"
        />
      )}
      <div className="relative grid grid-cols-1 gap-2.5 px-3.5 py-3">
        <div className="flex items-center gap-3">
          <span data-state={state} className="cb-lamp h-5 w-1.5 shrink-0 rounded-full" />
          {/* 按住可以拖动，点一下展开详情。 */}
          <button
            type="button"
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
            className={cn(
              'min-w-0 flex-1 cursor-[inherit] rounded-md text-left outline-none focus-visible:ring-2 focus-visible:ring-ring',
              !channel.on && 'opacity-50',
            )}
          >
            <span className="flex min-w-0 items-center gap-1 text-sm leading-snug font-semibold">
              <span title={name} translate={connection ? 'no' : undefined} className="truncate">
                {name}
              </span>
              <ChevronDown
                aria-hidden="true"
                className={cn('cb-faint size-3.5 shrink-0 transition-transform duration-200', open && 'rotate-180')}
              />
            </span>
            <span className="cb-faint flex min-w-0 gap-2 text-xs leading-relaxed">
              {site && (
                <span translate="no" title={site} className="truncate">
                  {site}
                </span>
              )}
              {state !== 'on' && status !== '已停用' && (
                <span
                  title={status}
                  className={cn(
                    'max-w-[70%] shrink-0 truncate font-medium',
                    state === 'error' ? 'text-[var(--cb-down)]' : 'text-[var(--cb-warn)]',
                  )}
                >
                  {status}
                </span>
              )}
            </span>
          </button>
          {connection?.expired ? (
            // 在新标签页打开，这里没保存的修改不会丢。
            <Button asChild size="xs" variant="secondary">
              <Link to={editConnectionPath(connection.accountId)} target="_blank">
                更新凭据
              </Link>
            </Button>
          ) : (
            connection &&
            connection.status !== 'ok' && (
              <Button size="xs" variant="secondary" onClick={onEnableConnection}>
                启用连接
              </Button>
            )
          )}
          {!isNarrow && weight}
          {!isNarrow && priority}
          {share !== undefined && (
            <span title="分到的请求" className="min-w-9 shrink-0 text-right text-control font-semibold tabular-nums">
              {share > 0 && share < 1 ? '<1' : Math.round(share)}%
            </span>
          )}
          <Switch
            size="sm"
            aria-label={`启用通道 ${name}`}
            disabled={locked}
            checked={channel.on}
            onCheckedChange={(on) => onPatch({ on })}
          />
          {!locked && (
            <Button
              variant="ghost"
              size="icon-xs"
              className="-mr-1.5"
              aria-label={`移除通道 ${name}`}
              onClick={onRemove}
            >
              <X />
            </Button>
          )}
        </div>
        {isNarrow && (weight || priority) && (
          <div className="flex items-center gap-2 pl-4.5">
            {priority}
            {weight}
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
