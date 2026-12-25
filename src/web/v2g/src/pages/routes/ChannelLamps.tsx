import { cn } from '@/lib/utils';
import {
  buildChannelPriorityBuckets,
  channelName,
  channelStatus,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';

const MAX_LAMPS = 10;

/** 一条路由的通道：一盏灯一条，按优先级排列。分了几档时每一档前面写明 P 几。 */
export function ChannelLamps({
  route,
  connById,
}: {
  route: RouteItem;
  connById: ReadonlyMap<string, RouteConnection>;
}) {
  const tiers =
    route.strategy === 'round_robin'
      ? [route.channels]
      : buildChannelPriorityBuckets(route.channels).map((bucket) => bucket.channels);
  let left = MAX_LAMPS;
  const shown = tiers.map((channels) => {
    const visible = channels.slice(0, Math.max(0, left));
    left -= visible.length;
    return visible;
  });
  return (
    <span className={cn('inline-flex items-center', tiers.length > 1 ? 'gap-2' : 'gap-2.5')}>
      {shown.map(
        (channels, tier) =>
          channels.length > 0 && (
            <span key={tier} className="inline-flex items-center gap-1">
              {tiers.length > 1 && (
                <span className="cb-faint mr-0.5 text-[0.625rem] leading-none font-medium tabular-nums">P{tier}</span>
              )}
              {channels.map((channel) => {
                const connection = connById.get(channel.connId);
                const { state, status } = channelStatus(route, channel, connection);
                return (
                  <span
                    key={channel.id}
                    data-state={state}
                    title={[connection && channelName(route, connection), connection?.site, tiers.length > 1 && `P${tier}`, status].filter(Boolean).join('，')}
                    className="cb-lamp h-4 w-1.5 shrink-0 rounded-full"
                  />
                );
              })}
            </span>
          ),
      )}
      {route.channels.length > MAX_LAMPS && (
        <span className="cb-faint text-xs tabular-nums">+{route.channels.length - MAX_LAMPS}</span>
      )}
    </span>
  );
}
