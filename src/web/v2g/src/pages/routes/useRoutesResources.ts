import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { BATCH_ID_LIMIT, runIdBatches, type BatchResult } from '../../../../../shared/batchWrite.js';
import { getAuthSession, isCurrentAuthSession, subscribeAuthSession } from '../../../../authSession';
import { inTurn } from '@/components/shared/inTurn';
import { toast } from '@/components/ui/toast';
import {
  api,
  ApiError,
  type ApiRequestOptions,
  type ManagedRoute,
  type ManagedRouteChannel,
  type MarketplaceModel,
  type RouteWritePayload,
} from '../../../../api';
import { parseServerUtcDateTime } from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';
import type { RouteDecision } from '../../../../../shared/tokenRouteContract';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { useSwitches } from '@/components/shared/useSwitches';
import { resolveBrand } from '@/lib/modelPresentation';
import type { Model } from '@/types';
import { connectionNamer, readConnections, type ConnectionNamer } from '../management/connectionNames';
import { connectionSwitch } from '../management/useConnectionSwitches';
import {
  ACCOUNT_STATES,
  routePayload,
  type ChannelRecord,
  type RouteAccount,
  type RouteItem,
  type RouteChannel,
  type RouteConnection,
} from './routePresentation';

function channelRecord(channel: ManagedRouteChannel, nameOf: ConnectionNamer): ChannelRecord {
  return {
    routeId: channel.routeId,
    siteId: channel.site.id,
    success: channel.successCount ?? 0,
    failed: channel.failCount ?? 0,
    cost: channel.totalCost ?? 0,
    lastUsedAt: channel.lastUsedAt,
    consecutiveFails: channel.consecutiveFailCount,
    cooldownUntil: channel.cooldownUntil,
    manual: channel.manualOverride === true,
    pool: channel.routeUnit && {
      name: channel.routeUnit.name,
      members: channel.routeUnit.members.map((member) => nameOf(member.accountId, member.username)),
    },
  };
}

function channelView(channel: ManagedRouteChannel): RouteChannel {
  return {
    id: String(channel.id),
    identityRevision: channel.account.identityRevision,
    connId: `channel:${channel.id}`,
    accountId: channel.accountId,
    tokenId: channel.tokenId,
    oauthRouteUnitId: channel.oauthRouteUnitId,
    sourceModel: channel.sourceModel,
    weight: channel.weight ?? 10,
    priority: channel.priority ?? 0,
    sortOrder: channel.sortOrder,
    on: channel.enabled === true,
  };
}

export function projectRoutesResources(
  data: {
    routes: ManagedRoute[];
    decisions: Record<string, RouteDecision>;
    models: MarketplaceModel[];
  } | null,
  nameOf: ConnectionNamer,
) {
  const models = data?.models ?? [];
  const accounts = new Map<number, RouteAccount>();
  const accountOf = (id: number, username: string | null, status: string | null | undefined) => {
    const account = accounts.get(id) ?? {
      id,
      name: nameOf(id, username),
      status: status === 'active' || status === 'expired' ? status : 'disabled',
    };
    accounts.set(id, account);
    return { accountId: id, name: account.name, ...ACCOUNT_STATES[account.status] };
  };
  const connections = new Map<string, RouteConnection>();
  for (const model of models) {
    for (const account of model.accounts) {
      const credentials = account.tokens.length
        ? account.tokens
        : [{ id: null, name: null }];
      for (const token of credentials) {
        const id = `candidate:${account.id}:${token.id ?? 'direct'}:${model.name}`;
        connections.set(id, {
          id,
          ...accountOf(account.id, account.username, account.status),
          tokenId: token.id,
          sourceModel: model.name,
          token: token.name,
          site: account.site,
          platform: account.platform ?? '',
          latency: account.latency ?? 0,
          balance: account.balance,
          models: [model.name],
        });
      }
    }
  }
  const routes: RouteItem[] = (data?.routes ?? []).map((route) => {
    for (const channel of route.channels) {
      const id = `channel:${channel.id}`;
      connections.set(id, {
        id,
        ...accountOf(channel.accountId, channel.account.username, channel.account.status),
        tokenId: channel.tokenId,
        sourceModel: channel.sourceModel,
        token: channel.routeUnit?.name ?? channel.token?.name,
        site: channel.site.name,
        platform: channel.site.platform,
        latency: channel.successCount
          ? Math.round((channel.totalLatencyMs ?? 0) / channel.successCount)
          : 0,
        balance: channel.account.balance,
        models: channel.sourceModel ? [channel.sourceModel] : [],
        record: channelRecord(channel, nameOf),
      });
    }
    return {
      id: String(route.id),
      updatedAt: route.updatedAt,
      modelId: route.modelPattern,
      name: route.displayName ?? undefined,
      enabled: route.enabled === true,
      strategy: route.routingStrategy,
      preset: route.routingConfig ? 'cost' : undefined,
      routeMode: route.routeMode,
      modelMapping: route.modelMapping,
      sourceRouteIds: route.sourceRouteIds,
      channels: route.channels.map(channelView),
      displayIcon: route.displayIcon,
      requestCount: route.channels.reduce(
        (sum, channel) => sum + (channel.successCount ?? 0) + (channel.failCount ?? 0),
        0,
      ),
      decision: data?.decisions[String(route.id)],
      matchedModelIds: models
        .filter((model) => model.routeIds?.includes(route.id))
        .map((model) => model.name),
    };
  });
  return {
    routes,
    accounts: [...accounts.values()],
    connById: connections as ReadonlyMap<string, RouteConnection>,
    modelById: new Map(
      models.map((model): [string, Model] => [
        model.name,
        {
          id: model.name,
          name: model.name,
          provider: resolveBrand(model.name)?.name ?? '其他',
          input: null,
          output: null,
          ctx: '',
          tags: model.tags,
        },
      ]),
    ),
  };
}

/** 档内顺序没变时沿用原来的序号，不牵动其他通道。 */
function changedOrder(ordered: { actual: ManagedRouteChannel; priority: number }[]) {
  const tiers = new Map<number, typeof ordered>();
  for (const item of ordered) tiers.set(item.priority, [...(tiers.get(item.priority) ?? []), item]);
  return [...tiers.values()].flatMap((tier) => {
    const kept = tier.every(({ actual }, index) => {
      const previous = tier[index - 1];
      return !previous || previous.actual.sortOrder < actual.sortOrder
        || (previous.actual.sortOrder === actual.sortOrder && previous.actual.id < actual.id);
    });
    return tier.flatMap(({ actual, priority }, index) => {
      const sortOrder = kept ? actual.sortOrder : index;
      return priority === (actual.priority ?? 0) && sortOrder === actual.sortOrder
        ? []
        : [{ id: actual.id, priority, sortOrder }];
    });
  });
}

export function sameChannelIdentity(item: ManagedRouteChannel | RouteChannel, channel: RouteChannel) {
  return (
    item.accountId === channel.accountId &&
    item.tokenId === channel.tokenId &&
    item.oauthRouteUnitId === channel.oauthRouteUnitId &&
    item.sourceModel === channel.sourceModel
  );
}

function matchesRemovedChannel(item: ManagedRouteChannel, removed: RouteChannel, kept?: RouteChannel) {
  if (String(item.id) === removed.id) return true;
  // 重试时原编号可能已换好令牌，不能把它算进另一条同令牌通道的删除候选。
  if (kept && String(item.id) === kept.id && sameChannelIdentity(item, kept)) return false;
  return sameChannelIdentity(item, removed);
}

const channelConflict = '无法确认通道变更，请重新读取并核对';
const unconfirmed = '无法确认通道已移除，请重新读取并核对';

function matchDraftChannels(routeId: number, original: RouteChannel[], draft: RouteChannel[], current: ManagedRouteChannel[]) {
  // 换令牌时草稿编号没变，但服务端重新匹配后，新旧令牌可能各有一条通道。
  const previous = new Map(original.map((channel) => [channel.id, channel]));
  const claimed = new Map<number, RouteChannel>();
  const matched = draft.map((channel) => {
    const before = previous.get(channel.id);
    if (before && sameChannelIdentity(before, channel)) previous.delete(channel.id);
    const byId = current.find((item) => String(item.id) === channel.id);
    const candidates = byId ? [byId] : current.filter((item) => sameChannelIdentity(item, channel));
    const [actual] = candidates;
    if (actual) {
      if (
        candidates.length > 1 || actual.routeId !== routeId || claimed.has(actual.id) ||
        (!sameChannelIdentity(actual, channel) && (!before || !sameChannelIdentity(actual, before)))
      ) throw new Error(channelConflict);
      claimed.set(actual.id, channel);
    }
    return { channel, actual };
  });

  // 只移除明确删掉或换过令牌的旧来源。换号后只能删除唯一的自动通道。
  const removed = [...previous.values()];
  const targets = new Set<number>();
  for (const channel of removed) {
    const matches = current.filter((item) => matchesRemovedChannel(item, channel, claimed.get(item.id)));
    if (matches.length > 1) throw new Error(unconfirmed);
    const [actual] = matches;
    if (!actual || claimed.has(actual.id)) continue;
    if (
      actual.routeId !== routeId ||
      !sameChannelIdentity(actual, channel) ||
      (String(actual.id) !== channel.id && actual.manualOverride !== false)
    ) throw new Error(unconfirmed);
    targets.add(actual.id);
  }
  for (const item of current) {
    if (claimed.has(item.id) || targets.has(item.id)) continue;
    if (draft.some((channel) => sameChannelIdentity(item, channel))) throw new Error(channelConflict);
  }
  return { matched, removed, targets };
}

type Receipt = { result: BatchResult; retryRouteIds: number[] };
type OnSyncFailure = (ids: number[]) => void;

function failureReason(reason: string) {
  switch (reason) {
    case 'routeNotFound': return '路由不存在';
    case 'routeModeConflict': return '路由模式已变更，请重新打开后核对';
    case 'routeChanged': return '路由已变更，请重新打开后核对';
    case 'invalidSourceRoutes': return '请选择有效的来源路由';
    case 'routingStrategyConflict': return '路由预设和调度方式不匹配';
    case 'missingModelPattern': return '请填写模型匹配规则';
    case 'channelNotFound': return '通道不存在';
    case 'channelConflict': return channelConflict;
    case 'groupChannelsReadOnly': return '请在来源路由中修改通道';
    case 'invalidChannelToken': return '令牌不可用，请重新选择';
    case 'unsupportedModel': return '该令牌不支持当前模型';
    case 'accountChanged': return '连接身份已变更，请重新打开后核对';
    case 'accountNotFound': return '连接不存在';
    default: return '操作失败，请重新读取并核对';
  }
}

export function confirmRouteWrite(receipt: Receipt, onSyncFailure: OnSyncFailure) {
  if (receipt.retryRouteIds.length) onSyncFailure(receipt.retryRouteIds);
  const failed = receipt.result.items.filter(item => item.write === 'failed');
  if (failed.length) throw new Error(failed.map(item => `#${item.id} ${failureReason(item.reason)}`).join('，'));
  return receipt.result.items[0]!.id;
}

export type RouteSaveProgress = {
  confirmed?: { signature: string; updatedAt: string | null };
  failure?: 'rejected' | { submitted: string };
  syncUnconfirmed?: boolean;
};

// 只比对路由主配置。合并路由把对外名称写作匹配规则，来源顺序不参与匹配。
function routeSignature(route: RouteWritePayload | ManagedRoute) {
  const stored = 'id' in route;
  const group = route.routeMode === 'explicit_group';
  return JSON.stringify({
    routeMode: route.routeMode,
    modelPattern: group && !stored ? route.displayName : route.modelPattern,
    displayName: route.displayName,
    displayIcon: route.displayIcon ?? null,
    modelMapping: route.modelMapping,
    enabled: route.enabled,
    sourceRouteIds: group ? [...new Set(route.sourceRouteIds)].sort((a, b) => a - b) : [],
    routingStrategy: route.routingStrategy,
    cost: stored ? !!route.routingConfig : route.routingPreset === 'cost',
  });
}

function versionAdvanced(expected: string | null, current: string | null) {
  const before = parseServerUtcDateTime(expected);
  const after = parseServerUtcDateTime(current);
  return !!after && (expected === null || (!!before && after > before));
}

async function verifyRouteUpdate(
  id: number, signal: AbortSignal, expected: string | null, baseline: string, submitted?: string,
) {
  // 列表的后台刷新可能早于本次保存，不能拿它当作重试时的版本。
  const routes = await api.routes.list({ signal }).catch(() => {
    signal.throwIfAborted();
    throw new Error('无法确认写入结果，请重新读取并核对');
  });
  signal.throwIfAborted();
  const matches = routes.filter(route => route.id === id);
  const [route] = matches;
  if (!route) throw new Error(failureReason('routeNotFound'));
  const signature = routeSignature(route);
  const unchanged = route.updatedAt === expected && signature === baseline;
  // 组策略未变时，setGroupSources 仍可能把独享来源从默认的 weighted 改为组策略。
  const mayUpdateSources = route.routeMode === 'explicit_group'
    && route.routingStrategy !== 'weighted' && route.sourceRouteIds.length > 0;
  const applied = signature === submitted && (signature !== baseline || mayUpdateSources)
    && versionAdvanced(expected, route.updatedAt);
  if (matches.length !== 1 || (!unchanged && !applied)) throw new Error(failureReason('routeChanged'));
  return { route, signature, applied };
}

export async function persistRouteDraft(
  draft: RouteItem,
  signal: AbortSignal,
  original: RouteItem | null,
  onSyncFailure: OnSyncFailure = () => {},
  saved: RouteSaveProgress = {},
): Promise<number> {
  const payload = routePayload(draft);
  const confirm = (receipt: Receipt) => confirmRouteWrite(receipt, onSyncFailure);
  // 创建只写一次。通道由服务端匹配，回读后打开真实编号。
  if (!original) return confirm(await api.routes.create(payload, { signal }));

  const id = Number(original.id);
  const signature = routeSignature(payload);
  const { confirmed, failure } = saved;
  let expectedUpdatedAt = confirmed ? confirmed.updatedAt : original.updatedAt;
  if (expectedUpdatedAt === undefined) throw new Error(failureReason('routeChanged'));
  let verified: ManagedRoute | undefined;
  if (failure !== 'rejected' && (failure || confirmed?.signature === signature)) {
    // 写入前就中断时，仍以最后确认的配置为准。只有用户再次保存才会提交当前草稿。
    const baseline = confirmed?.signature ?? routeSignature(routePayload(original));
    const checked = await verifyRouteUpdate(id, signal, expectedUpdatedAt, baseline, failure?.submitted);
    expectedUpdatedAt = checked.route.updatedAt;
    saved.confirmed = { signature: checked.signature, updatedAt: expectedUpdatedAt };
    if (checked.applied) saved.syncUnconfirmed = true;
    delete saved.failure;
    // 改过配置可能重新匹配通道，只在无需主写时复用这次读取。
    if (checked.signature === signature) verified = checked.route;
  }
  if (!verified) {
    const receipt = await api.routes.update({ id, ...payload, expectedUpdatedAt }, { signal }).catch(error => {
      const rejected = error instanceof ApiError && error.status >= 400 && error.status < 500 && error.status !== 408;
      saved.failure = rejected ? 'rejected' : { submitted: signature };
      throw error;
    });
    // 明确拒绝不能通过回读转成成功，也不能抹掉之前部分保存的基线。
    if (receipt.result.summary.failed) saved.failure = 'rejected';
    confirm(receipt);
    saved.confirmed = { signature, updatedAt: receipt.updatedAt };
    delete saved.failure;
  }
  if (draft.routeMode === 'explicit_group' || JSON.stringify(draft.channels) === JSON.stringify(original.channels)) return id;
  try {
    const current = verified?.channels ?? await api.routes.channels(id, { signal });
    const { matched, removed, targets } = matchDraftChannels(id, original.channels, draft.channels, current);
    // 新通道的真实编号最后才返回，按草稿位置放回，避免把新通道全部排到档尾。
    const resolved: [number, RouteChannel][] = [];
    const updates: Parameters<typeof api.routes.updateChannels>[0]['updates'] = [];
    const additions: Parameters<typeof api.routes.createChannels>[0]['channels'] = [];
    const remove = async (target: number) => {
      confirm(await api.routes.removeChannel({ id: target, expectedRouteId: id }, { signal }));
      targets.delete(target);
    };
    for (const [index, { channel, actual }] of matched.entries()) {
      if (actual) {
        const stored = channelView(actual);
        const changes = {
          ...(channel.tokenId !== stored.tokenId && { tokenId: channel.tokenId }),
          ...(channel.weight !== stored.weight && { weight: channel.weight }),
          ...(channel.on !== stored.on && { enabled: channel.on }),
        };
        if (Object.keys(changes).length > 0) {
          // 换到同一草稿里刚移除的令牌时，先释放明确移除的旧绑定，避免生成两个相同来源。
          const occupied = current.find(item => targets.has(item.id) && sameChannelIdentity(item, channel));
          if (occupied) await remove(occupied.id);
          updates.push({ id: actual.id, ...changes, expectedRouteId: id, expectedIdentityRevision: channel.identityRevision });
        }
        resolved[index] = [actual.id, channel];
        continue;
      }
      if (channel.oauthRouteUnitId) throw new Error('OAuth 路由池已变化，请回读后重试');
      additions.push({
        id: index + 1, accountId: channel.accountId, tokenId: channel.tokenId,
        sourceModel: channel.sourceModel, priority: channel.priority, weight: channel.weight, enabled: channel.on,
        expectedIdentityRevision: channel.identityRevision,
      });
    }

    const update = async (changes: typeof updates) => {
      for (let start = 0; start < changes.length; start += BATCH_ID_LIMIT) {
        signal.throwIfAborted();
        confirm(await api.routes.updateChannels({ updates: changes.slice(start, start + BATCH_ID_LIMIT) }, { signal }));
      }
    };
    await update(updates);
    for (let start = 0; start < additions.length; start += BATCH_ID_LIMIT) {
      signal.throwIfAborted();
      const channels = additions.slice(start, start + BATCH_ID_LIMIT);
      const receipt = await api.routes.createChannels({ routeId: id, channels }, { signal });
      confirm(receipt);
      for (const row of channels) {
        const channel = draft.channels[row.id - 1]!;
        const created = receipt.channels[row.id]!;
        if (channel.tokenId !== null && created.tokenId !== channel.tokenId) throw new Error(channelConflict);
        resolved[row.id - 1] = [created.id, { ...channel, tokenId: created.tokenId }];
      }
    }
    const retained = new Map(resolved);
    if (retained.size !== draft.channels.length) throw new Error(channelConflict);
    for (const target of targets) await remove(target);
    const reread = await api.routes.channels(id, { signal });
    for (const item of reread) {
      if (retained.has(item.id)) continue;
      if (removed.some((channel) => matchesRemovedChannel(item, channel))) throw new Error(unconfirmed);
      if (draft.channels.some((channel) => sameChannelIdentity(item, channel))) throw new Error(channelConflict);
    }
    const ordered = Array.from(retained, ([channelId, channel]) => {
      const actual = reread.find((item) => item.id === channelId);
      if (!actual || actual.routeId !== id || !sameChannelIdentity(actual, channel)) throw new Error(channelConflict);
      return { actual, priority: channel.priority };
    });
    const ordering = changedOrder(ordered);
    await update(ordering.map(item => ({
      ...item, expectedRouteId: id, expectedIdentityRevision: retained.get(item.id)?.identityRevision,
    })));
    return id;
  } catch (error) {
    const partial = `路由 ${id} 已保存部分配置`;
    const reason = error instanceof Error ? error.message : '保存失败';
    throw new Error(`${[partial, reason].join('；')}。保留草稿后可重试。`);
  }
}

const routeSwitch = {
  isOn: ({ enabled }: RouteItem) => enabled !== false,
  turn: (route: RouteItem, enabled: boolean): RouteItem => ({ ...route, enabled }),
  nameOf: ({ name, modelId }: RouteItem) => name || modelId,
  atOnce: BATCH_ID_LIMIT,
  stopOnError: true,
};

function useRouteSync() {
  const [pending, setPending] = useState<number[]>([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const running = useRef<Set<number> | null>(null);
  useEffect(() => subscribeAuthSession(() => {
    running.current = null;
    setPending([]);
    setError('');
    setBusy(false);
  }), []);
  const remember = useCallback((ids: number[]) => {
    // 同一目标再次失败后，上一轮回执不再能确认它的状态。
    for (const id of ids) running.current?.delete(id);
    setPending(previous => [...new Set([...previous, ...ids])]);
  }, []);
  const retry = async () => {
    if (running.current || !pending.length) return;
    const outstanding = new Set(pending);
    running.current = outstanding;
    setError('');
    setBusy(true);
    const session = getAuthSession();
    try {
      await inTurn(async () => {
        for await (const result of runIdBatches(pending, ids => api.routes.retrySync(ids, { signal: session.signal }), session.signal)) {
          if (!isCurrentAuthSession(session)) return;
          const items = result.items.filter(item => outstanding.has(item.id));
          for (const item of items) outstanding.delete(item.id);
          const done = new Set(items.filter(item => item.sync === 'succeeded' || item.reason === 'patternRouteNotFound').map(item => item.id));
          if (items.some(item => item.reason === 'patternRouteNotFound')) toast.info('部分路由已移除或不再需要同步');
          if (done.size < items.length) setError('部分通道仍未同步，请重试');
          setPending(previous => previous.filter(id => !done.has(id)));
        }
      });
    } catch {
      if (outstanding.size && isCurrentAuthSession(session)) setError('无法确认通道同步结果，请重新读取并核对');
    } finally {
      if (isCurrentAuthSession(session)) {
        running.current = null;
        setBusy(false);
        invalidateDomains(['routes', 'models'], session);
      }
    }
  };
  return { pending, busy, error, remember, retry };
}

/** `view` 是当前的筛选、排序和页码，`inspected` 是正在编辑的路由。 */
export function useRoutesResources({ view, inspected }: { view: string; inspected: string | null }) {
  const { t } = useI18n();
  const sync = useRouteSync();
  const defaults = useDomainResource(
    ['settings'],
    (signal) => api.routes.defaults({ signal }),
    { enabled: inspected === 'create' },
  );
  const resource = useDomainResource(
    ['routes', 'models', 'accounts', 'tokens', 'oauth', 'sites', 'settings'],
    async (signal) => {
      const [routes, marketplace, connections] = await Promise.all([
        api.routes.list({ signal }),
        api.getModelsMarketplace({ scope: 'known' }, { signal }),
        readConnections({ signal }),
      ]);
      const decisions: Record<string, RouteDecision> = {};
      for (let offset = 0; offset < routes.length; offset += BATCH_ID_LIMIT) {
        const routeIds = routes.slice(offset, offset + BATCH_ID_LIMIT).map(route => route.id);
        const result = await api.routes.decisions({ routeIds }, { signal });
        Object.assign(decisions, result.decisions);
      }
      return { routes, decisions, models: marketplace.models, connections };
    },
  );
  const nameOf = useMemo(() => connectionNamer(resource.data?.connections ?? [], t), [resource.data, t]);
  const read = useMemo(() => projectRoutesResources(resource.data, nameOf), [resource.data, nameOf]);
  const routeSwitches = useSwitches<RouteItem>({
    ...routeSwitch,
    save: async (rows, enabled, options: ApiRequestOptions) => {
      const ids = rows.map(row => Number(row.id));
      const receipt = await api.routes.setEnabled({ ids, enabled }, options);
      if (receipt.retryRouteIds.length) sync.remember(receipt.retryRouteIds);
      return receipt.result.items.flatMap(item => item.write === 'failed'
        ? [{ id: String(item.id), message: failureReason(item.reason) }] : []);
    },
    rows: read.routes,
    source: resource.data,
    domains: ['routes', 'models'],
    view,
  });
  const connectionSwitches = useSwitches<RouteAccount>({
    ...connectionSwitch,
    rows: read.accounts,
    source: resource.data,
    nameOf: ({ name }) => name,
    // 用到这个连接的路由可能跟着变成可用或不可用，先留在原处。
    onFlip: (flipped) => {
      const ids = new Set(flipped.map(({ id }) => id));
      routeSwitches.hold(
        read.routes.filter(({ channels }) => channels.some(({ accountId }) => ids.has(accountId))),
      );
    },
    view,
    drawer: inspected ?? '',
  });
  const connById = useMemo(() => {
    if (connectionSwitches.rows === read.accounts) return read.connById;
    const shown = new Map(connectionSwitches.rows.map(({ id, status }) => [id, ACCOUNT_STATES[status]]));
    return new Map(
      [...read.connById].map(([id, connection]) => [id, { ...connection, ...shown.get(connection.accountId) }]),
    );
  }, [read, connectionSwitches.rows]);
  return {
    resource,
    routes: routeSwitches.rows,
    accounts: connectionSwitches.rows,
    connById,
    /** 读到的那一刻的连接，不带刚拨动的结果，排序和归类用。 */
    readConnById: read.connById,
    modelById: read.modelById,
    nameOf,
    routeSwitches,
    sync,
    connectionSwitches,
    defaults,
  };
}

export type RoutesResources = ReturnType<typeof useRoutesResources>;
