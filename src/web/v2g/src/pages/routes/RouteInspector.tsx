import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { FlaskConical } from 'lucide-react';
import { toast } from '@/components/ui/toast';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { Input, SegmentedControl, SegmentedControlItem } from '@/components/ui/controls';
import { useSidebar } from '@/components/ui/sidebar';
import { ErrorText } from '@/components/shared/ErrorText';
import { Choice, Editor, Field, FormSection, Toggle } from '@/components/shared/ManagementUi';
import { ModelPicker } from '@/components/shared/ModelPicker';
import { ChannelPriorityBoard } from '@/pages/routes/ChannelPriorityBoard';
import { ChannelRow } from './ChannelRow';
import { SourceRoutes } from './SourceRoutes';
import { NO_ICON, RouteAvatar, brandIconValue } from './RouteAvatar';
import { getAllBrands } from '../../../../components/brandRegistry';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import {
  STRATEGIES,
  candidateOf,
  channelDisplayShare,
  channelName,
  routePayload,
  validateRoute,
  type RouteChannel,
  type RouteConnection,
  type RouteIssue,
  type RouteItem,
  type SimulationResult,
  type Strategy,
} from './routePresentation';
import { persistRouteDraft, RouteSaveError, useRoutingResources } from './useRoutesResources';
import { api, type RouteDraftPreview } from '../../../../api';
import { previewProtocolOptions } from '../../../../domain/protocolRouting';
import { getAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { setSiteModelsDisabled, useResourceAction } from '../management/resourceQueries';
import { createUuid } from '../../../../browser';
import { useI18n } from '../../../../i18n';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';

type MatchMode = 'model' | 'glob' | 'regex' | 'group';

const SIMULATED_REQUESTS = 100;

const ICON_OPTIONS = [
  { value: '', label: '按模型名识别' },
  { value: NO_ICON, label: '不显示' },
  ...getAllBrands().map((brand) => ({
    value: brandIconValue(brand),
    label: brand.name,
    icon: <BrandAvatar brand={brand} size={16} />,
  })),
];

function canonicalRouteSignature(route: RouteItem): string {
  return JSON.stringify({
    id: route.id,
    name: route.name?.trim() || undefined,
    modelId: route.modelId,
    enabled: route.enabled !== false,
    strategy: route.strategy,
    preset: route.preset,
    routeMode: route.routeMode,
    modelMapping: route.modelMapping,
    sourceRouteIds: route.sourceRouteIds,
    displayIcon: route.displayIcon || null,
    channels: route.channels.map((ch) => ({
      id: ch.id,
      tokenId: ch.tokenId,
      connId: ch.connId,
      weight: ch.weight,
      priority: ch.priority ?? 0,
      on: ch.on,
    })),
  });
}

const isExact = (modelId: string) => !modelId.startsWith('re:') && !/[?*]/.test(modelId);

export function RouteInspector({
  initial,
  create,
  simulateOnOpen = false,
  onClose,
}: {
  initial: RouteItem;
  create: boolean;
  /** 从“模拟选路”打开时直接给出结果。 */
  simulateOnOpen?: boolean;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const { isNarrow } = useSidebar();
  const { state, mutate, connById, resource } = useRoutingResources();
  const operation = useRef<AbortController | null>(null);
  const simulation = useRef<AbortController | null>(null);
  const exclusion = useResourceAction();
  const [saving, setSaving] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [protocol, setProtocol] = useState<RouteDraftPreview['protocol']>();
  const [testModel, setTestModel] = useState(initial.matchedModelIds[0] ?? '');
  useEffect(
    () => () => {
      operation.current?.abort();
      simulation.current?.abort();
    },
    [],
  );
  const [draft, setDraft] = useState<RouteItem>(() => structuredClone(initial));
  const [error, setError] = useState<string | Error>();
  const [issue, setIssue] = useState<RouteIssue | null>(null);
  const fieldId = useId();
  const [openChannels, setOpenChannels] = useState<ReadonlySet<string>>(new Set());
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const simSeedRef = useRef(0);

  // 连接状态变化后，旧的模拟结果不再可信。
  useEffect(() => {
    setSimResult(null);
    simSeedRef.current = 0;
  }, [state.connections]);

  // 切换匹配方式时保留另一侧草稿，避免误点清空
  const initialIsRegex = initial.modelId.startsWith('re:');
  const [matchMode, setMatchMode] = useState<MatchMode>(
    initialIsRegex ? 'regex' : isExact(initial.modelId) ? 'model' : 'glob',
  );
  const [exactDraft, setExactDraft] = useState(initialIsRegex ? '' : initial.modelId);
  const [regexDraft, setRegexDraft] = useState(initialIsRegex ? initial.modelId.slice(3) : '');

  const patch = useCallback(
    (value: Partial<RouteItem> | ((prev: RouteItem) => Partial<RouteItem>)) => {
      simulation.current?.abort();
      setSimulating(false);
      setDraft((prev) => ({
        ...prev,
        decision: undefined,
        ...(typeof value === 'function' ? value(prev) : value),
      }));
      setError(undefined);
      setIssue(null);
      setSimResult(null);
      simSeedRef.current = 0;
    },
    [],
  );

  const handleExactModelChange = useCallback(
    (modelId: string) => {
      setExactDraft(modelId);
      patch({ modelId });
    },
    [patch],
  );

  const patchChannel = (connId: string, value: Partial<RouteChannel>) => {
    patch((prev) => ({
      channels: prev.channels.map((c) => (c.connId === connId ? { ...c, ...value } : c)),
    }));
  };

  const switchMode = (mode: MatchMode) => {
    setMatchMode(mode);
    patch({
      routeMode: mode === 'group' ? 'explicit_group' : 'pattern',
      modelId: mode === 'regex' ? `re:${regexDraft}` : exactDraft,
    });
  };

  const grouped = draft.routeMode === 'explicit_group';
  const patterned = !grouped && (matchMode === 'glob' || matchMode === 'regex');
  const matching = useDomainResource(
    ['models'],
    (signal) => api.matchRouteModels(draft.modelId, { signal }),
    { resourceKey: draft.modelId, enabled: patterned },
  );
  const matched = patterned ? matching.data : null;
  const patternError = matching.loading ? undefined : matched?.error;

  // 先列提供所选模型的连接，再按能否使用排序。
  const availableConns = useMemo(() => {
    const rank = (connection: (typeof state.connections)[number]) =>
      Number(connection.sourceModel !== draft.modelId) * 2 + Number(connection.status !== 'ok');
    return state.connections
      .filter(
        (c) =>
          c.id.startsWith('candidate:') &&
          !draft.channels.some(
            (ch) =>
              ch.accountId === c.accountId &&
              ch.tokenId === c.tokenId &&
              ch.sourceModel === c.sourceModel,
          ),
      )
      .sort((left, right) => rank(left) - rank(right))
      .map((c) => ({
        value: c.id,
        label: channelName(draft, c),
        description: [c.site, c.expired ? t('凭据已失效') : c.status === 'ok' ? '' : t('已停用')]
          .filter(Boolean)
          .join('，'),
      }));
  }, [state.connections, draft, t]);

  // 凭据失效的连接直接启用没有用，在通道里提示更新凭据。
  const disabledConnIds = useMemo(
    () => [
      ...new Set(
        draft.channels
          .filter((ch) => {
            const conn = ch.on ? connById.get(ch.connId) : undefined;
            return conn !== undefined && conn.status !== 'ok' && !conn.expired;
          })
          .map((ch) => ch.connId),
      ),
    ],
    [draft.channels, connById],
  );
  const enableConnections = (ids: string[]) =>
    void mutate({ type: 'connection.toggle', ids, enabled: true });

  /** 换过令牌后还没有保存，名称按新的令牌写。 */
  const connectionOf = (channel: RouteChannel) => {
    const connection = connById.get(channel.connId);
    if (!connection || connection.tokenId === channel.tokenId) return connection;
    const chosen = state.connections.find(
      (item) =>
        item.id.startsWith('candidate:') &&
        item.accountId === channel.accountId &&
        item.tokenId === channel.tokenId,
    );
    return chosen ? { ...connection, tokenId: chosen.tokenId, name: chosen.name } : connection;
  };
  /** 通道实际调用的模型。匹配规则没有指定来源模型时不确定。 */
  const modelOf = (channel: RouteChannel) =>
    channel.sourceModel || (isExact(draft.modelId) ? draft.modelId : '');
  /** 同一个连接里能调用这个模型、并且没有被其他通道占用的令牌。 */
  const tokensFor = (channel: RouteChannel) =>
    state.connections.flatMap((item) =>
      item.id.startsWith('candidate:') &&
      item.accountId === channel.accountId &&
      item.sourceModel === modelOf(channel) &&
      item.tokenId !== null &&
      !draft.channels.some(
        (other) =>
          other !== channel &&
          other.accountId === item.accountId &&
          other.tokenId === item.tokenId &&
          modelOf(other) === item.sourceModel,
      )
        ? [{ id: item.tokenId, name: item.name }]
        : [],
    );
  // 新建时不选通道就会自动加入，不需要这个按钮。
  const addable = create
    ? []
    : state.connections.filter(
        (item) =>
          item.sourceModel === draft.modelId &&
          item.status === 'ok' &&
          availableConns.some((option) => option.value === item.id),
      );
  const addConnections = (connections: RouteConnection[]) =>
    patch((prev) => ({
      channels: [
        ...prev.channels,
        ...connections.map((connection, index) => ({
          id: createUuid(),
          connId: connection.id,
          accountId: connection.accountId,
          tokenId: connection.tokenId,
          oauthRouteUnitId: null,
          sourceModel: connection.sourceModel,
          sortOrder: prev.channels.length + index,
          weight: 10,
          priority: 0,
          on: true,
        })),
      ],
    }));
  const excludeModel = async (channel: RouteChannel, siteId: number) => {
    const model = modelOf(channel);
    const done = await exclusion.run(
      (options) => setSiteModelsDisabled(siteId, [model], true, options),
      ['sites', 'models', 'routes'],
      '模型已在这个站点禁用',
    );
    if (!done) return;
    patch((prev) => ({
      channels: prev.channels.filter(
        (item) => connById.get(item.connId)?.record?.siteId !== siteId || modelOf(item) !== model,
      ),
    }));
  };

  /** 焦点移到要改的那一项；它在收起的设置里时返回 false。 */
  const focusField = (field: RouteIssue['field']) => {
    const control = document
      .getElementById(`${fieldId}-${field}`)
      ?.querySelector<HTMLElement>('input:not([aria-hidden="true"]), [role="checkbox"]');
    control?.focus();
    return Boolean(control);
  };
  const issueId = (field: RouteIssue['field']) => `${fieldId}-${field}-error`;
  const invalidProps = (field: RouteIssue['field']) =>
    issue?.field === field ? { 'aria-invalid': true, 'aria-describedby': issueId(field) } : {};
  const issueText = (field: RouteIssue['field']) =>
    issue?.field === field && (
      <p id={issueId(field)} role="alert" className="text-xs text-[var(--cb-down)]">
        {issue.message}
      </p>
    );

  const handleSave = async () => {
    if (operation.current) return;
    const missing = validateRoute(draft);
    if (missing) {
      setError(undefined);
      if (focusField(missing.field)) setIssue(missing);
      else setError(missing.message);
      return;
    }
    // 规则写错的原因已经写在输入框下面。
    if (patternError && focusField('model')) return;
    const controller = new AbortController();
    operation.current = controller;
    setSaving(true);
    setError(undefined);
    const session = getAuthSession();
    try {
      await persistRouteDraft(draft, controller.signal);
      invalidateDomains(['routes', 'models'], session);
      await resource.reload({ silent: true });
      if (controller.signal.aborted) return;
      toast.success(create ? '路由已创建' : '路由已保存');
      onClose();
    } catch (error) {
      if (controller.signal.aborted || isAbortError(error)) return;
      if (error instanceof RouteSaveError && error.savedRouteId)
        setDraft((previous) => ({ ...previous, id: String(error.savedRouteId) }));
      setError(error instanceof Error ? error : '保存失败');
      invalidateDomains(['routes', 'models'], session);
    } finally {
      operation.current = null;
      if (!controller.signal.aborted) setSaving(false);
    }
  };

  const excludeActionFor = (channel: RouteChannel) => {
    const siteId = connById.get(channel.connId)?.record?.siteId;
    if (siteId === undefined || !modelOf(channel) || exclusion.busy) return undefined;
    return () => void excludeModel(channel, siteId);
  };

  // 精确路由和合并路由只对应一个模型名，匹配规则才需要指定用哪个模型来模拟。
  const requestModel = grouped
    ? (draft.name ?? '').trim()
    : isExact(draft.modelId)
      ? draft.modelId
      : testModel.trim();

  const simulate = async () => {
    if (!requestModel) return;
    simulation.current?.abort();
    const controller = new AbortController();
    simulation.current = controller;
    // 图标不影响选路，预览接口不接受这个字段。
    const { displayIcon: _icon, ...preview } = routePayload(draft);
    setSimulating(true);
    setError(undefined);
    try {
      const routeId = Number(draft.id);
      const response = await api.previewRoute(
        {
          model: requestModel,
          protocol,
          iterations: SIMULATED_REQUESTS,
          seed: ++simSeedRef.current,
          route: {
            ...preview,
            ...(Number.isSafeInteger(routeId) && routeId > 0 ? { id: routeId } : {}),
            modelPattern: draft.modelId || draft.name || '',
            // 停用的路由也能先看看启用后怎么分配。
            enabled: true,
            channels: grouped
              ? []
              : draft.channels.map((channel, sortOrder) => ({
                  id: /^\d+$/.test(channel.id) ? Number(channel.id) : channel.id,
                  accountId: channel.accountId,
                  tokenId: channel.tokenId,
                  oauthRouteUnitId: channel.oauthRouteUnitId,
                  sourceModel: channel.sourceModel,
                  priority: channel.priority,
                  weight: channel.weight,
                  enabled: channel.on,
                  sortOrder,
                })),
          },
        },
        { signal: controller.signal },
      );
      if (controller.signal.aborted) return;
      const counts: Record<string, number> = {};
      for (const channel of draft.channels)
        counts[channel.connId] = response.counts[channel.id] ?? 0;
      setSimResult({
        runs: SIMULATED_REQUESTS,
        counts,
        eligible: draft.channels.filter((channel) =>
          response.decision.candidates.some(
            (candidate) =>
              String(response.channelIds[candidate.channelId] ?? candidate.channelId) ===
                channel.id && candidate.eligible,
          ),
        ),
        decision: response.decision,
      });
      setDraft((previous) => ({
        ...previous,
        decision: response.decision,
        previewChannelIds: response.channelIds,
      }));
    } catch (error) {
      if (!controller.signal.aborted && !isAbortError(error))
        setError(error instanceof Error ? error : '模拟失败');
    } finally {
      if (!controller.signal.aborted) setSimulating(false);
    }
  };
  // 只在打开时跑一次，之后由按钮触发。
  const openedForSimulation = useRef(simulateOnOpen);
  useEffect(() => {
    if (!openedForSimulation.current) return;
    openedForSimulation.current = false;
    void simulate();
  });

  /** 一条通道分到多少请求：模拟过就用模拟结果，否则用服务端算好的概率。 */
  const shareOf = (channel: RouteChannel): number | undefined => {
    if (simResult) return ((simResult.counts[channel.connId] ?? 0) / simResult.runs) * 100;
    // 改动后还没有重新计算，不显示旧的概率。
    if (draft.strategy !== 'weighted' || !draft.decision || draft.channels.length < 2) return undefined;
    // 停用的路由没有计算过，写 0% 会被误以为分不到请求。
    if (!candidateOf(draft, channel)) return undefined;
    return channelDisplayShare(draft, channel).pct;
  };
  const weightMatters = (channel: RouteChannel) =>
    draft.strategy === 'weighted' &&
    draft.channels.filter((item) => item.on && (item.priority ?? 0) === (channel.priority ?? 0)).length > 1;

  const modeControl = (create || !grouped) && (
    <SegmentedControl
      value={matchMode}
      onValueChange={(mode) => switchMode(mode as MatchMode)}
      size="sm"
      aria-label="匹配方式"
    >
      <SegmentedControlItem value="model">指定模型</SegmentedControlItem>
      <SegmentedControlItem value="glob">通配符</SegmentedControlItem>
      <SegmentedControlItem value="regex">正则</SegmentedControlItem>
      {/* 路由类型只能在新建时选择。 */}
      {create && <SegmentedControlItem value="group">合并路由</SegmentedControlItem>}
    </SegmentedControl>
  );
  // 手机上四个选项和标签放不进一行。
  const modeBelow = isNarrow && create;
  const modelField = (
    <Field group label="模型" action={!modeBelow && modeControl}>
      {modeBelow && modeControl}
      {grouped ? (
        <div id={`${fieldId}-name`} className="grid gap-2">
          <Input
            aria-label="对外模型名"
            value={draft.name ?? ''}
            onChange={(e) => patch({ name: e.target.value })}
            placeholder="应用请求时填写的模型名"
            maxLength={100}
            {...invalidProps('name')}
          />
          {issueText('name')}
        </div>
      ) : patterned ? (
        <div id={`${fieldId}-model`} className="grid gap-2">
          <Input
            aria-label={matchMode === 'regex' ? '正则表达式' : '通配符'}
            value={matchMode === 'regex' ? regexDraft : exactDraft}
            onChange={(e) => {
              const text = e.target.value;
              if (matchMode === 'regex') {
                setRegexDraft(text);
                patch({ modelId: `re:${text}` });
              } else handleExactModelChange(text);
            }}
            placeholder={matchMode === 'regex' ? '^claude-.*-sonnet$' : 'gpt-5*'}
            autoComplete="off"
            spellCheck={false}
            className="font-mono text-control md:text-control"
            {...(matched?.error
              ? { 'aria-invalid': true, 'aria-describedby': issueId('model') }
              : invalidProps('model'))}
          />
          {issue ? (
            issueText('model')
          ) : matched?.error ? (
            <p id={issueId('model')} role="alert" className="text-xs text-[var(--cb-down)]">
              <ErrorText error={matched.error} expandable />
            </p>
          ) : (
            matched && (
              <p className="cb-faint text-xs leading-relaxed">
                {`匹配到 ${matched.matches.length.toLocaleString()} 个模型`}
                {matched.matches.length > 0 && (
                  <span translate="no">
                    ：{matched.matches.slice(0, 6).join('、')}
                    {matched.matches.length > 6 && '…'}
                  </span>
                )}
              </p>
            )
          )}
        </div>
      ) : (
        <div id={`${fieldId}-model`} className="grid gap-2">
          <ModelPicker
            value={exactDraft}
            onValueChange={handleExactModelChange}
            placeholder="选择模型…"
            {...invalidProps('model')}
          />
          {issueText('model')}
        </div>
      )}
    </Field>
  );

  // 已有的精确路由很少改模型，放进高级设置；匹配规则本身就是这条路由的内容，始终显示。
  const modelInAdvanced = !create && !grouped && isExact(initial.modelId);
  const canSimulate = draft.channels.length > 0;

  return (
    <Editor
      title={create ? '新建路由' : '编辑路由'}
      avatar={!create && <RouteAvatar route={initial} size={36} />}
      description={!create && <span translate="no">{initial.name || initial.modelId}</span>}
      draft={canonicalRouteSignature(draft)}
      saving={saving}
      saveLabel={create ? '创建路由' : undefined}
      savingLabel={create ? '正在创建…' : undefined}
      error={error || exclusion.error}
      onClose={onClose}
      onSave={() => void handleSave()}
    >
      {!modelInAdvanced && (create || !grouped) && modelField}

      {grouped && (
        <Field group label="合并哪些路由">
          <div id={`${fieldId}-sources`} className="grid gap-2">
            <SourceRoutes
              routes={state.routes.filter(
                (route) =>
                  route.routeMode === 'pattern' && isExact(route.modelId) && route.id !== draft.id,
              )}
              value={draft.sourceRouteIds}
              onChange={(sourceRouteIds) => patch({ sourceRouteIds })}
            />
            {issueText('sources')}
          </div>
        </Field>
      )}

      <div className="grid gap-3.5">
        <Field group label="调度方式" hint={STRATEGIES[draft.strategy].desc}>
          <Choice
            tiles
            label="调度方式"
            value={draft.strategy}
            onChange={(strategy) => patch({ strategy: strategy as Strategy, preset: undefined })}
            options={(Object.keys(STRATEGIES) as Strategy[]).map((key) => ({
              value: key,
              label: STRATEGIES[key].label,
            }))}
            className="grid-cols-3"
          />
        </Field>
        {draft.strategy === 'weighted' && (
          <Toggle
            label="成本优先"
            checked={draft.preset === 'cost'}
            onChange={(cost) => patch({ preset: cost ? 'cost' : 'balanced' })}
          />
        )}
      </div>

      {/* 合并路由的通道在来源路由里维护，这里只展示。 */}
      {(!grouped || (!create && draft.channels.length > 0)) && (
        <Field
          group
          label="通道"
          action={
            <span className="flex items-center gap-1">
              {disabledConnIds.length > 1 && (
                <Button size="xs" variant="ghost" onClick={() => enableConnections(disabledConnIds)}>
                  {`启用 ${disabledConnIds.length} 个已停用的连接`}
                </Button>
              )}
              {canSimulate && (
                <Button
                  size="xs"
                  variant="secondary"
                  title={`按 ${SIMULATED_REQUESTS} 次请求模拟分配，不会真的发出`}
                  disabled={simulating || !requestModel}
                  onClick={() => void simulate()}
                >
                  <FlaskConical />
                  {simulating ? '正在模拟…' : '模拟选路'}
                </Button>
              )}
            </span>
          }
        >
          {canSimulate && (
            <Choice
              label="模拟请求协议"
              value={protocol ?? ''}
              options={previewProtocolOptions}
              onChange={(value) => {
                setProtocol((value || undefined) as RouteDraftPreview['protocol']);
                patch({});
              }}
            />
          )}
          {canSimulate && patterned && (
            <Input
              aria-label="模拟时请求的模型"
              placeholder="模拟时请求的模型"
              value={testModel}
              onChange={(event) => {
                setTestModel(event.target.value);
                patch({});
              }}
              onKeyDown={(event) => {
                // 回车用来模拟，不能提交外层的保存表单。
                if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
                event.preventDefault();
                void simulate();
              }}
            />
          )}
          {simResult && (
            <p
              role="status"
              className={simResult.eligible.length > 0 ? 'sr-only' : 'text-xs font-medium text-[var(--cb-down)]'}
            >
              {simResult.eligible.length > 0
                ? `模拟完成，占比是 ${SIMULATED_REQUESTS} 次请求的分配`
                : '没有可用的通道，请求会失败'}
            </p>
          )}
          {draft.channels.length > 0 && (
            <ChannelPriorityBoard
              channels={draft.channels}
              strategy={draft.strategy}
              locked={grouped}
              nameOf={(channel) => {
                const connection = connectionOf(channel);
                return connection ? channelName(draft, connection) : '连接已移除';
              }}
              onReorder={(channels) => patch({ channels })}
              renderChannel={({ channel, bucketIndex, bucketCount, isDragging, onTierChange }) => (
                <ChannelRow
                  route={draft}
                  channel={channel}
                  connection={connectionOf(channel)}
                  share={shareOf(channel)}
                  weighted={weightMatters(channel)}
                  tier={bucketIndex}
                  tiers={
                    draft.strategy === 'round_robin'
                      ? 0
                      : Math.min(bucketCount + 1, draft.channels.length)
                  }
                  extensible={bucketCount < draft.channels.length}
                  locked={grouped}
                  dragging={isDragging}
                  open={openChannels.has(channel.connId)}
                  onOpenChange={(open) =>
                    setOpenChannels((prev) => {
                      const next = new Set(prev);
                      if (open) next.add(channel.connId);
                      else next.delete(channel.connId);
                      return next;
                    })
                  }
                  onPatch={(value) => patchChannel(channel.connId, value)}
                  onTierChange={onTierChange}
                  onRemove={() =>
                    patch((prev) => ({
                      channels: prev.channels.filter((item) => item.connId !== channel.connId),
                    }))
                  }
                  onEnableConnection={() => enableConnections([channel.connId])}
                  tokens={tokensFor(channel)}
                  onExcludeModel={excludeActionFor(channel)}
                />
              )}
            />
          )}
          {!grouped && (
            <Combobox
              aria-label="添加通道"
              value=""
              options={availableConns}
              translateLabels={false}
              onValueChange={(connId) => {
                const connection = connById.get(connId);
                if (connection) addConnections([connection]);
              }}
              placeholder="添加通道…"
              emptyText="没有可添加的连接"
            />
          )}
          {!grouped && addable.length > 1 && (
            <Button
              size="xs"
              variant="ghost"
              className="justify-self-start"
              onClick={() => addConnections(addable)}
            >
              {`添加全部 ${addable.length} 个可用的连接`}
            </Button>
          )}
          {draft.channels.length === 0 && (
            <p className="cb-faint text-xs">
              {create ? '不选则自动加入提供这个模型的连接' : '没有通道时，请求会失败'}
            </p>
          )}
        </Field>
      )}

      <FormSection title="高级设置" defaultOpen={Boolean(initial.modelMapping)}>
        {modelInAdvanced && modelField}
        {(!grouped || !create) && (
          <div id={`${fieldId}-name`} className="grid gap-2">
            <Field label="对外模型名">
              <Input
                value={draft.name ?? ''}
                onChange={(e) => patch({ name: e.target.value })}
                placeholder={grouped ? '应用请求时填写的模型名' : '留空则和模型名相同'}
                maxLength={100}
                {...invalidProps('name')}
              />
            </Field>
            {issueText('name')}
          </div>
        )}
        <Field label="图标">
          <Combobox
            aria-label="图标"
            options={ICON_OPTIONS}
            value={draft.displayIcon ?? ''}
            onValueChange={(icon) => patch({ displayIcon: icon || null })}
          />
        </Field>
        <Field label="模型映射（JSON）">
          <Input
            value={draft.modelMapping ?? ''}
            onChange={(event) => patch({ modelMapping: event.target.value || null })}
            placeholder='{"请求的模型":"实际调用的模型"}'
            autoComplete="off"
            spellCheck={false}
            className="font-mono text-control md:text-control"
          />
        </Field>
      </FormSection>
      {draft.decision && draft.decision.summary.length > 0 && (
        <FormSection title="选路依据">
          <ul className="cb-muted grid gap-1.5 text-xs leading-relaxed">
            {draft.decision.summary.map((line, index) => (
              <li key={index}>{line}</li>
            ))}
          </ul>
        </FormSection>
      )}
    </Editor>
  );
}
