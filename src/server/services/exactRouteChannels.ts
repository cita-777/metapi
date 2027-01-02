import { and, eq, inArray, isNull } from 'drizzle-orm';
import { type db, schema } from '../db/index.js';
import { getPreferredAccountToken } from './accountTokenService.js';
import { automaticChannelCondition } from './patternRouteChannelSyncService.js';

type Channel = typeof schema.routeChannels.$inferSelect;
export type ExactChannelCandidate = Pick<Channel, 'accountId' | 'tokenId' | 'oauthRouteUnitId'>;

export function exactChannelKey({ accountId, tokenId, oauthRouteUnitId }: ExactChannelCandidate) {
  return oauthRouteUnitId ? `route-unit:${oauthRouteUnitId}` : `${accountId}:${tokenId ?? 'account'}`;
}

export function planExactChannels(
  existing: readonly Channel[],
  candidates: ReadonlyMap<string, ExactChannelCandidate>,
) {
  const pending = new Map(candidates);
  const unbound: Channel[] = [];
  const stale: number[] = [];
  for (const channel of existing) {
    const key = exactChannelKey(channel);
    if (candidates.has(key)) pending.delete(key);
    else if (channel.tokenId == null && channel.oauthRouteUnitId == null) unbound.push(channel);
    else if (!channel.manualOverride) stale.push(channel.id);
  }
  return { pending, unbound, stale };
}

export async function reconcileExactChannels(
  tx: typeof db,
  routeId: number,
  { pending, unbound, stale }: ReturnType<typeof planExactChannels>,
) {
  // 删除旧令牌会留下空绑定。先让手动通道认领新的默认令牌，保留停用状态、优先级和使用统计。
  const { routeChannels } = schema;
  // 合并池时没有待绑定的令牌。不要在事务中为每个旧通道重复查询账号和令牌。
  const tokenOwners = new Set<number>();
  if (unbound.length) {
    for (const { accountId, tokenId } of pending.values()) {
      if (tokenId != null) tokenOwners.add(accountId);
    }
  }
  let rebound = false;
  unbound.sort((a, b) => Number(b.manualOverride) - Number(a.manualOverride));
  for (const channel of unbound) {
    const preferred = tokenOwners.has(channel.accountId) ? await getPreferredAccountToken(channel.accountId, tx) : null;
    if (preferred && pending.delete(exactChannelKey({ ...channel, tokenId: preferred.id }))) {
      // 快照之后若通道被用户改绑或删除，尊重该次写入，不再用旧快照补一条通道。
      const updated = await tx.update(routeChannels).set({ tokenId: preferred.id }).where(and(
        eq(routeChannels.id, channel.id), eq(routeChannels.routeId, routeId), eq(routeChannels.accountId, channel.accountId),
        isNull(routeChannels.tokenId), isNull(routeChannels.oauthRouteUnitId),
      )).run();
      if (updated.changes > 0) rebound = true;
    } else if (!channel.manualOverride) {
      stale.push(channel.id);
    }
  }

  for (const candidate of pending.values()) {
    await tx.insert(routeChannels).values({
      routeId, ...candidate, priority: 0, weight: 10, enabled: true, manualOverride: false,
    }).run();
  }

  // 只清理快照中已过期的自动通道，写入时再确认没有转为手动维护。
  const removed = stale.length
    ? (await tx.delete(routeChannels).where(and(
      eq(routeChannels.routeId, routeId), inArray(routeChannels.id, stale), automaticChannelCondition(),
    )).run()).changes
    : 0;
  return { created: pending.size, removed, rebound };
}
