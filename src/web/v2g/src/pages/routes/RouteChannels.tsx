import { useState, type ReactNode } from 'react';
import type { LampState } from '@/components/shared/Lamps';
import type { Failure } from '@/components/shared/RowFailure';
import type { TokenOption } from './ChannelDetails';
import { ChannelPriorityBoard } from './ChannelPriorityBoard';
import { ChannelRow } from './ChannelRow';
import {
  buildChannelPriorityBuckets,
  channelName,
  channelStatus,
  isServing,
  shortNames,
  wholePercents,
  type ChannelPriorityBucket,
  type RouteChannel,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';
import { levelOf, TierSplit, type Adjust } from './TierSplit';
import type { useRoutePreview } from './useRoutePreview';
import { weightsFor } from './weights';

/** 按权重分流时，`now` 是正在使用的那一档，都不可用时是 -1。 */
function tierWord(tier: number, now: number): string {
  if (tier === now) return tier === 0 ? '优先使用' : '正在使用';
  return now === -1 || tier < now ? '都不可用' : `P${tier - 1} 都不可用时使用`;
}

/**
 * 路由的通道，按优先级一档一档往下排。每一档先画出请求怎么分，再列出是哪几条通道。
 * 分界线、占比和权重是同一件事的三种改法，改一个其余的马上跟着变。
 */
export function RouteChannels({
  route,
  preview,
  locked,
  action,
  connectionOf,
  failureOf,
  onChange,
  onEnableConnection,
  tokensFor,
  excludeActionFor,
}: {
  route: RouteItem;
  preview: ReturnType<typeof useRoutePreview>;
  /** 合并路由的通道在来源路由里维护，这里只展示。 */
  locked: boolean;
  /** 放在第一档标题的右边。 */
  action?: ReactNode;
  connectionOf: (channel: RouteChannel) => RouteConnection | undefined;
  /** 连接没有启用成功的原因。 */
  failureOf: (channel: RouteChannel) => Failure | undefined;
  onChange: (next: (channels: RouteChannel[]) => RouteChannel[]) => void;
  onEnableConnection: (channel: RouteChannel) => void;
  tokensFor: (channel: RouteChannel) => TokenOption[];
  excludeActionFor: (channel: RouteChannel) => (() => void) | undefined;
}) {
  /** 指着哪一条通道，行和分流条上的那一段一起亮。 */
  const [active, setActive] = useState<string | null>(null);
  const [openIds, setOpenIds] = useState<ReadonlySet<string>>(new Set());
  const setOpen = (connId: string, open: boolean) =>
    setOpenIds((prev) => {
      const next = new Set(prev);
      if (open) next.add(connId);
      else next.delete(connId);
      return next;
    });
  /** 最后填的占比，写出来的数字和填的一样。 */
  const [typed, setTyped] = useState<ReadonlyMap<string, number>>();
  const byWeight = route.strategy === 'weighted';
  const byPriority = route.strategy !== 'round_robin';
  const names = shortNames(route, connectionOf);
  const states = new Map<string, { state: LampState; serving: boolean }>(
    route.channels.map((channel) => {
      const { state } = channelStatus(preview.route, channel, connectionOf(channel));
      return [channel.id, { state, serving: isServing(preview.route, channel, state) }];
    }),
  );
  const serves = ({ id }: RouteChannel) => states.get(id)?.serving === true;
  /** 正在使用的是第几档。 */
  const nowOf = (buckets: readonly ChannelPriorityBucket[]) =>
    buckets.findIndex(({ channels }) => channels.some(serves));
  const distribution = (channels: RouteChannel[]) => {
    const serving = channels.filter(serves);
    const mix = serving.length > 0 ? preview.mixOf(serving) : new Map<string, number>();
    return {
      mix,
      percents: mix && wholePercents(mix, byWeight ? typed : undefined),
      most: mix ? Math.max(0, ...mix.values()) : 0,
    };
  };
  // 稳定优先的顺位只决定轮转顺序。所有顺位共用一条分流条，占比合计为 100%。
  const shared = byWeight ? undefined : distribution(route.channels);
  /** 从现在的权重开始改，一档里的通道一起算。 */
  const grab = ({ channels }: ChannelPriorityBucket): Adjust => {
    const serving = channels.filter(serves);
    const idle = channels.filter((channel) => !serves(channel));
    const before = new Map(channels.map(({ id, weight }) => [id, weight]));
    const { rates } = preview;
    let last = before;
    return (target) => {
      const next = target ? weightsFor(serving, rates, target, idle) : before;
      if ([...next].every(([id, weight]) => last.get(id) === weight)) return false;
      last = next;
      setTyped(target?.size === 1 ? target : undefined);
      onChange((all) => all.map((channel) => ({ ...channel, weight: next.get(channel.id) ?? channel.weight })));
      return true;
    };
  };
  const adjustable = (bucket: ChannelPriorityBucket) =>
    byWeight && !locked && bucket.channels.filter(serves).length > 1;
  // 拖动通道时分流条不会忽然出现或消失，松手以后再变。
  const split = new Set(
    (byPriority ? buildChannelPriorityBuckets(route.channels) : [{ channels: route.channels }]).flatMap(({ channels }) =>
      channels.length > 1 ? channels.map(({ connId }) => connId) : [],
    ),
  );
  const hasBar = ({ channels }: ChannelPriorityBucket, dragging: string | null) =>
    dragging === null
      ? channels.length > 1
      : channels.some(({ connId }) => connId !== dragging && split.has(connId));

  return (
    <ChannelPriorityBoard
      channels={route.channels}
      strategy={route.strategy}
      locked={locked}
      nameOf={(channel) => {
        const connection = connectionOf(channel);
        return connection ? channelName(route, connection) : '连接已移除';
      }}
      onReorder={(channels) => onChange(() => channels)}
      renderTier={({ buckets, bucketIndex, dragging }) => {
        const bucket = buckets[bucketIndex]!;
        const rotation = route.strategy === 'stable_first' && buckets.length > 1 && (
          <span className="text-control font-semibold tabular-nums">{`顺位 P${bucketIndex}`}</span>
        );
        if (rotation && bucketIndex > 0) return rotation;
        const now = nowOf(buckets);
        const channels = rotation ? buckets.flatMap((tier) => tier.channels) : bucket.channels;
        const serving = channels.filter(serves);
        const { mix, percents } = shared ?? distribution(channels);
        const pointed = dragging ? channels.find(({ connId }) => connId === dragging)?.id : active;
        const showBar = byWeight
          ? hasBar(bucket, dragging) && (bucketIndex === now || !locked)
          : channels.length > 1;
        return (
          <div className="grid gap-2.5">
            <div className="flex min-h-5 items-center justify-between gap-3">
              {byWeight && buckets.length > 1 ? (
                <span className="flex min-w-0 items-baseline gap-2">
                  <span className="text-control font-semibold tabular-nums">P{bucketIndex}</span>
                  <span className="cb-muted truncate text-xs">{tierWord(bucketIndex, now)}</span>
                </span>
              ) : (
                <span className="text-control font-semibold">通道</span>
              )}
              {bucketIndex === 0 && action}
            </div>
            {showBar && (
              <TierSplit
                parts={channels.map((channel) => ({
                  id: channel.id,
                  name: names.get(channel.id) || '连接已移除',
                  state: states.get(channel.id)?.state ?? 'on',
                  share: serves(channel) ? (mix?.get(channel.id) ?? 100 / serving.length) : 0,
                  percent: percents?.get(channel.id) ?? 0,
                }))}
                lit={!byWeight || bucketIndex === now}
                known={mix !== null}
                grab={mix && adjustable(bucket) ? () => grab(bucket) : undefined}
                active={serving.some(({ id }) => id === pointed) ? (pointed ?? null) : null}
                onActive={setActive}
                onOpen={(id) => {
                  const channel = channels.find((item) => item.id === id);
                  if (channel) setOpen(channel.connId, !openIds.has(channel.connId));
                }}
              />
            )}
            {rotation}
          </div>
        );
      }}
      renderChannel={({ channel, buckets, bucketIndex, dragging, onTierChange }) => {
        const bucket = buckets[bucketIndex]!;
        const standby = byWeight && bucketIndex !== nowOf(buckets);
        const { mix, percents, most } = shared ?? distribution(bucket.channels);
        const several = bucket.channels.filter(serves).length > 1;
        // 备用的一档只有一条时，占比没有什么可说的。
        const silent = !serves(channel) || (standby && (!several || locked));
        const level = mix ? levelOf(mix.get(channel.id) ?? 0, most) : 1;
        return (
          <ChannelRow
            route={preview.route}
            channel={channel}
            connection={connectionOf(channel)}
            shortName={names.get(channel.id) ?? ''}
            share={silent ? undefined : (percents?.get(channel.id) ?? null)}
            level={level}
            standby={standby}
            grab={adjustable(bucket) ? () => grab(bucket) : undefined}
            failure={failureOf(channel)}
            weighted={byWeight && bucket.channels.filter(({ on }) => on).length > 1}
            tier={bucketIndex}
            tiers={byPriority ? Math.min(buckets.length + 1, route.channels.length) : 0}
            extensible={buckets.length < route.channels.length}
            locked={locked}
            dragging={dragging === channel.connId}
            active={dragging === null && active === channel.id}
            onActive={(on) => setActive(on ? channel.id : null)}
            open={openIds.has(channel.connId)}
            onOpenChange={(open) => setOpen(channel.connId, open)}
            onPatch={(value) =>
              onChange((all) => all.map((item) => (item.connId === channel.connId ? { ...item, ...value } : item)))
            }
            onTierChange={onTierChange}
            onRemove={() => onChange((all) => all.filter(({ connId }) => connId !== channel.connId))}
            onEnableConnection={() => onEnableConnection(channel)}
            tokens={tokensFor(channel)}
            onExcludeModel={excludeActionFor(channel)}
          />
        );
      }}
    />
  );
}
