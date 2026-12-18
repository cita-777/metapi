import { Checkbox } from '@/components/ui/checkbox';
import { formatDurationMs } from '../../../../domain/displayFormat';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { FlaskConical, Play, Power, Repeat, Save, Trash2 } from 'lucide-react';
import { toast } from '@/components/ui/toast';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/overlays';
import { Badge } from '@/components/ui/primitives';
import { BarList } from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/primitives';
import { Combobox } from '@/components/ui/combobox';
import {
  ConfirmationPopover,
  ConfirmationPopoverContent,
  ConfirmationPopoverTrigger,
} from '@/components/ui/overlays';
import { Input } from '@/components/ui/controls';
import { Label } from '@/components/ui/primitives';
import { SegmentedControl, SegmentedControlItem } from '@/components/ui/controls';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/overlays';
import { Slider } from '@/components/ui/controls';
import { Stepper } from '@/components/ui/controls';
import { Switch } from '@/components/ui/controls';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/controls';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { ModelPicker } from '@/components/shared/ModelPicker';
import { PiMascot } from '@/components/shared/PiMascot';
import { ChannelPriorityBoard } from '@/pages/routes/ChannelPriorityBoard';
import {
  STATUS_META,
  STRATEGIES,
  channelDisplayShare,
  eligibleChannels,
  validateRoute,
  type RouteChannel,
  type RouteItem,
  type SimulationResult,
  type Strategy,
} from './routePresentation';
import { persistRouteDraft, RouteSaveError, useRoutingResources } from './useRoutesResources';
import { api } from '../../../../api';
import { getAuthSession } from '../../../../authSession';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';
import { routePayload } from './routePresentation';
import { cn } from '@/lib/utils';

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
    channels: route.channels.map((ch) => ({
      id: ch.id,
      connId: ch.connId,
      weight: ch.weight,
      priority: ch.priority ?? 0,
      on: ch.on,
    })),
  });
}

export function RouteInspector({
  initial,
  create,
  defaultTab = 'config',
  onClose,
}: {
  initial: RouteItem;
  create: boolean;
  defaultTab?: 'config' | 'simulate';
  onClose: () => void;
}) {
  const { state, mutate, models, connById, resource } = useRoutingResources();
  const operation = useRef<AbortController | null>(null);
  const simulation = useRef<AbortController | null>(null);
  const [saving, setSaving] = useState(false);
  const [simulating, setSimulating] = useState(false);
  const [testModel, setTestModel] = useState(initial.matchedModelIds[0] ?? initial.modelId);
  useEffect(
    () => () => {
      operation.current?.abort();
      simulation.current?.abort();
    },
    [],
  );
  const [draft, setDraft] = useState<RouteItem>(() => structuredClone(initial));
  const [tab, setTab] = useState<'config' | 'simulate'>(defaultTab);
  const [error, setError] = useState<string | null>(null);
  const [discardOpen, setDiscardOpen] = useState(false);
  const [simResult, setSimResult] = useState<SimulationResult | null>(null);
  const simCursorRef = useRef(0);
  const [sliderCaps, setSliderCaps] = useState<Record<string, number>>(() =>
    Object.fromEntries(
      initial.channels.map((ch, idx) => [ch.id ?? `${ch.connId}-${idx}`, Math.max(100, ch.weight)]),
    ),
  );

  // 连接状态实时变更时清空旧的选路模拟结果并重置轮询游标
  useEffect(() => {
    setSimResult(null);
    simCursorRef.current = 0;
  }, [state.connections]);

  // 切换匹配方式时保留另一侧草稿，避免误点清空
  const initialIsRegex = initial.modelId.startsWith('re:');
  const [matchMode, setMatchMode] = useState<'model' | 'regex' | 'glob'>(
    initialIsRegex ? 'regex' : /[?*]/.test(initial.modelId) ? 'glob' : 'model',
  );
  const [exactDraft, setExactDraft] = useState(initialIsRegex ? '' : initial.modelId);
  const [regexDraft, setRegexDraft] = useState(initialIsRegex ? initial.modelId.slice(3) : '');

  const dirty = useMemo(
    () => canonicalRouteSignature(draft) !== canonicalRouteSignature(initial),
    [draft, initial],
  );

  const patch = useCallback(
    (value: Partial<RouteItem> | ((prev: RouteItem) => Partial<RouteItem>)) => {
      simulation.current?.abort();
      setSimulating(false);
      setDraft((prev) => ({
        ...prev,
        decision: undefined,
        ...(typeof value === 'function' ? value(prev) : value),
      }));
      setError((prev) => (prev === null ? prev : null));
      setSimResult((prev) => (prev === null ? prev : null));
      simCursorRef.current = 0;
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

  const patchChannelByConnId = (connId: string, value: Partial<RouteChannel>) => {
    patch((prev) => ({
      channels: prev.channels.map((c) => (c.connId === connId ? { ...c, ...value } : c)),
    }));
  };

  const handleModeSwitch = (nextMode: string) => {
    const mode = nextMode as 'model' | 'regex' | 'glob';
    setMatchMode(mode);
    patch({ modelId: mode === 'regex' ? `re:${regexDraft}` : exactDraft });
  };

  const matching = useDomainResource(
    ['models'],
    (signal) => api.matchRouteModels(draft.modelId, { signal }),
    { resourceKey: draft.modelId, enabled: matchMode !== 'model' },
  );
  const regexPreview =
    matchMode !== 'model' && matching.data
      ? {
          valid: !matching.data.error,
          error: matching.data.error,
          matches: matching.data.matches.map((id) => ({ id, name: id })),
        }
      : null;

  const availableConns = useMemo(
    () =>
      state.connections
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
        .map((c) => ({
          value: c.id,
          label: `${c.name} · ${c.site}`,
          keywords: [c.name, c.site, c.id, c.platform ?? ''],
          group: c.status === 'ok' ? '已启用连接' : '已停用连接',
        })),
    [state.connections, draft.channels],
  );

  const eligible = useMemo(
    () => eligibleChannels(draft, state.connections),
    [draft, state.connections],
  );

  const disabledConnIds = useMemo(
    () => [
      ...new Set(
        draft.channels
          .filter((ch) => {
            if (!ch.on) return false;
            const conn = connById.get(ch.connId);
            return Boolean(conn && conn.status !== 'ok');
          })
          .map((ch) => ch.connId),
      ),
    ],
    [draft.channels, connById],
  );

  const requestClose = () => {
    if (dirty) setDiscardOpen(true);
    else onClose();
  };

  const handleSave = async () => {
    if (operation.current) return;
    const issue = validateRoute(draft, state.connections);
    if (issue) {
      setError(issue);
      setTab('config');
      return;
    }
    const controller = new AbortController();
    operation.current = controller;
    setSaving(true);
    const session = getAuthSession();
    try {
      await persistRouteDraft(draft, controller.signal);
      invalidateDomains(['routes', 'models'], session);
      await resource.reload({ silent: true });
      if (controller.signal.aborted) return;
      toast.success(create ? '新路由已创建' : '路由配置已保存');
      onClose();
    } catch (error) {
      if (controller.signal.aborted) return;
      if (error instanceof RouteSaveError && error.savedRouteId)
        setDraft((previous) => ({ ...previous, id: String(error.savedRouteId) }));
      setError(error instanceof Error ? error.message : '保存失败');
      invalidateDomains(['routes', 'models'], session);
    } finally {
      operation.current = null;
      if (!controller.signal.aborted) setSaving(false);
    }
  };

  const runSimulation = async (runs: number) => {
    simulation.current?.abort();
    const controller = new AbortController();
    simulation.current = controller;
    setSimulating(true);
    setError(null);
    try {
      const routeId = Number(draft.id);
      const response = await api.previewRoute(
        {
          model: testModel,
          iterations: runs,
          seed: ++simCursorRef.current,
          route: {
            ...routePayload(draft),
            ...(Number.isSafeInteger(routeId) && routeId > 0 ? { id: routeId } : {}),
            modelPattern: draft.modelId || draft.name || '',
            enabled: draft.enabled !== false,
            channels:
              draft.routeMode === 'explicit_group'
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
        runs,
        counts,
        eligible: draft.channels.filter((channel) =>
          response.decision.candidates.some(
            (candidate) =>
              String(response.channelIds[candidate.channelId] ?? candidate.channelId) ===
                channel.id && candidate.eligible,
          ),
        ),
        lastPickedConnId:
          draft.channels.find((channel) => (counts[channel.connId] ?? 0) > 0)?.connId ?? null,
        decision: response.decision,
        snapshotAt: response.snapshotAt,
      });
      setDraft((previous) => ({
        ...previous,
        decision: response.decision,
        previewChannelIds: response.channelIds,
      }));
    } catch (error) {
      if (!controller.signal.aborted) setError(error instanceof Error ? error.message : '模拟失败');
    } finally {
      if (!controller.signal.aborted) setSimulating(false);
    }
  };

  const simBarData = useMemo(() => {
    if (!simResult || simResult.eligible.length === 0) return [];
    return simResult.eligible
      .map((ch) => {
        const conn = connById.get(ch.connId);
        const count = simResult.counts[ch.connId] ?? 0;
        return {
          key: ch.connId,
          name: conn ? `${conn.name}（${conn.site}）` : ch.connId,
          translate: false,
          value: count,
        };
      })
      .sort((a, b) => b.value - a.value);
  }, [simResult, connById]);

  const title = create ? '新建路由' : draft.name || draft.modelId || '编辑路由';

  return (
    <>
      <Sheet open onOpenChange={(open) => !open && requestClose()}>
        <SheetContent closeLabel="关闭路由编辑器" className="sm:data-[side=right]:max-w-[44rem]">
          <SheetHeader className="pb-2">
            <div className="flex items-start gap-3">
              {draft.modelId && <BrandAvatar model={draft.modelId} size={40} framed />}
              <div className="min-w-0 flex-1">
                <SheetTitle translate={!create && (draft.name || draft.modelId) ? 'no' : undefined} className="truncate">{title}</SheetTitle>
                <SheetDescription className="mt-1 truncate">
                  配置模型匹配规则、优先级梯队与上游通道权重。
                </SheetDescription>
              </div>
            </div>
          </SheetHeader>

          <SheetBody className="space-y-5 pb-4">
            <Tabs
              value={tab}
              onValueChange={(v) => setTab(v as 'config' | 'simulate')}
              className="w-full"
            >
              <TabsList className="w-full">
                <TabsTrigger value="config" className="flex-1">
                  配置与通道 ({draft.channels.length})
                </TabsTrigger>
                <TabsTrigger value="simulate" className="flex-1">
                  <FlaskConical className="size-3.5" />
                  选路模拟
                </TabsTrigger>
              </TabsList>

              {error && (
                <div
                  role="alert"
                  className="mt-3 flex items-center gap-2.5 rounded-2xl bg-[var(--cb-down-soft)] p-3.5 text-sm text-[var(--cb-down)]"
                >
                  <PiMascot state="error" size={34} />
                  <span className="min-w-0 flex-1">{error}</span>
                </div>
              )}

              <TabsContent value="config" className="mt-4 space-y-5">
                {disabledConnIds.length > 0 && (
                  <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-2xl bg-[var(--cb-warn-soft)] px-3.5 py-3 text-xs">
                    <div className="flex min-w-0 items-center gap-2.5">
                      <PiMascot state="warning" size={36} />
                      <div className="min-w-0">
                        <p className="font-semibold text-[var(--cb-warn)]">
                          {disabledConnIds.length} 条已选通道的上游连接已停用
                        </p>
                        <p className="mt-0.5 text-[var(--cb-muted)]">
                          启用会写入真实账号状态，并保留当前路由草稿
                        </p>
                      </div>
                    </div>
                    <Button
                      type="button"
                      size="xs"
                      variant="secondary"
                      onClick={() => {
                        void mutate({
                          type: 'connection.toggle',
                          ids: disabledConnIds,
                          enabled: true,
                        });
                      }}
                    >
                      <Power />
                      启用关联连接
                    </Button>
                  </div>
                )}
                {/* 路由名称与总开关 */}
                <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_auto] sm:items-end">
                  <div className="space-y-1.5">
                    <Label htmlFor="route-name">路由别名（可选）</Label>
                    <Input
                      id="route-name"
                      value={draft.name ?? ''}
                      onChange={(e) => patch({ name: e.target.value })}
                      placeholder="留空则直接展示模型名称"
                      maxLength={100}
                    />
                  </div>
                  <div className="flex h-10 items-center justify-between gap-3 rounded-xl border border-input bg-card px-3.5 dark:bg-input/30">
                    <Label htmlFor="route-enabled" className="cursor-pointer">
                      启用路由
                    </Label>
                    <Switch
                      id="route-enabled"
                      checked={draft.enabled !== false}
                      onCheckedChange={(enabled) => patch({ enabled })}
                    />
                  </div>
                </div>

                {/* 匹配方式 */}
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <Label>模型匹配方式</Label>
                    <SegmentedControl
                      value={matchMode}
                      onValueChange={handleModeSwitch}
                      size="sm"
                      shape="rounded"
                      aria-label="选择匹配方式"
                    >
                      <SegmentedControlItem value="model">精确模型</SegmentedControlItem>
                      <SegmentedControlItem value="glob">通配符</SegmentedControlItem>
                      <SegmentedControlItem value="regex">正则表达式</SegmentedControlItem>
                    </SegmentedControl>
                  </div>

                  {matchMode === 'model' ? (
                    <ModelPicker
                      id="route-model-picker"
                      value={exactDraft}
                      onValueChange={handleExactModelChange}
                      placeholder={`从 ${models.length.toLocaleString()} 个模型中选择…`}
                    />
                  ) : (
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2">
                        <Badge
                          variant="tinted"
                          className="h-10 shrink-0 rounded-xl px-3.5 font-mono text-xs"
                        >
                          {matchMode === 'regex' ? 're:' : 'glob'}
                        </Badge>
                        <Input
                          id="route-regex-input"
                          aria-label="正则表达式"
                          value={matchMode === 'regex' ? regexDraft : exactDraft}
                          onChange={(e) => {
                            const val = e.target.value;
                            if (matchMode === 'regex') {
                              setRegexDraft(val);
                              patch({ modelId: `re:${val}` });
                              return;
                            }
                            setExactDraft(val);
                            patch({ modelId: val });
                          }}
                          placeholder="例如：^(claude|anthropic)/.*sonnet.*"
                          className="font-mono text-xs md:text-xs"
                        />
                      </div>
                      {regexPreview && (
                        <div className="rounded-control border border-separator bg-fill-faint p-3 text-xs">
                          {!regexPreview.valid ? (
                            <p className="text-destructive-ink">{regexPreview.error}</p>
                          ) : (
                            <div className="space-y-2">
                              <p className="text-muted-foreground">
                                实时命中当前目录{' '}
                                <strong className="font-semibold text-foreground tabular-nums">
                                  {regexPreview.matches.length.toLocaleString()}
                                </strong>{' '}
                                / {models.length.toLocaleString()} 个模型
                              </p>
                              {regexPreview.matches.length > 0 && (
                                <div className="flex flex-wrap gap-1.5">
                                  {regexPreview.matches.slice(0, 8).map((m) => (
                                    <Badge
                                      key={m.id}
                                      variant="secondary"
                                      className="max-w-52 font-mono text-xs"
                                    >
                                      <span translate="no" className="truncate">{m.id}</span>
                                    </Badge>
                                  ))}
                                  {regexPreview.matches.length > 8 && (
                                    <span className="self-center text-muted-foreground">
                                      等 {regexPreview.matches.length} 项
                                    </span>
                                  )}
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  )}
                </div>

                <div className="space-y-3 rounded-xl border border-separator p-3">
                  <Label>高级路由配置</Label>
                  {create && (
                    <SegmentedControl
                      value={draft.routeMode}
                      onValueChange={(value) =>
                        patch({
                          routeMode: value === 'explicit_group' ? 'explicit_group' : 'pattern',
                        })
                      }
                    >
                      <SegmentedControlItem value="pattern">匹配规则</SegmentedControlItem>
                      <SegmentedControlItem value="explicit_group">显式群组</SegmentedControlItem>
                    </SegmentedControl>
                  )}
                  {draft.routeMode === 'explicit_group' && (
                    <div className="space-y-2">
                      <p className="text-xs text-muted-foreground">
                        选择来源精确路由；通道配置在来源路由中维护。
                      </p>
                      {state.routes
                        .filter(
                          (route) =>
                            route.routeMode === 'pattern' &&
                            !/[?*]/.test(route.modelId) &&
                            !route.modelId.startsWith('re:') &&
                            route.id !== draft.id,
                        )
                        .map((route) => (
                          <label key={route.id} className="flex items-center gap-2 text-xs">
                            <Checkbox
                              checked={draft.sourceRouteIds.includes(Number(route.id))}
                              onCheckedChange={(checked) =>
                                patch({
                                  sourceRouteIds: checked
                                    ? [...draft.sourceRouteIds, Number(route.id)]
                                    : draft.sourceRouteIds.filter((id) => id !== Number(route.id)),
                                })
                              }
                            />
                            <span translate="no">{route.name || route.modelId}</span>
                            <a className="text-primary underline" href={`/routes?edit=${route.id}`}>
                              编辑来源
                            </a>
                          </label>
                        ))}
                    </div>
                  )}
                  <Label htmlFor="model-mapping">模型映射（JSON）</Label>
                  <Input
                    id="model-mapping"
                    value={draft.modelMapping ?? ''}
                    onChange={(event) => patch({ modelMapping: event.target.value || null })}
                    placeholder='{"请求模型":"实际上游模型"}'
                  />
                </div>

                {/* 调度策略 */}
                <div className="space-y-2.5">
                  <Label>调度策略</Label>
                  <SegmentedControl
                    value={draft.strategy}
                    onValueChange={(v) => patch({ strategy: v as Strategy, preset: undefined })}
                    shape="rounded"
                    className="w-full"
                    aria-label="调度策略"
                  >
                    {(Object.keys(STRATEGIES) as Strategy[]).map((key) => (
                      <SegmentedControlItem key={key} value={key}>
                        {STRATEGIES[key].label}
                      </SegmentedControlItem>
                    ))}
                  </SegmentedControl>
                  <p className="rounded-xl bg-[var(--cb-primary-soft)] px-3.5 py-2.5 text-xs leading-relaxed text-[var(--cb-primary-ink)]">
                    {STRATEGIES[draft.strategy].desc}
                  </p>
                </div>

                <div className="flex items-center justify-between gap-3 rounded-xl bg-fill-faint p-3 text-xs">
                  <span>成本优先：成本参与评分，仍受优先级、健康与负载约束，不保证最低价。</span>
                  <Switch
                    aria-label="成本优先"
                    checked={draft.preset === 'cost'}
                    onCheckedChange={(cost) =>
                      patch({ strategy: 'weighted', preset: cost ? 'cost' : 'balanced' })
                    }
                  />
                </div>
                {/* 上游通道管理 */}
                <div className="space-y-3">
                  <div className="flex items-center justify-between">
                    <Label className="text-sm font-semibold">上游通道</Label>
                    <Badge variant="secondary">{draft.channels.length} 条通道</Badge>
                  </div>

                  <Combobox
                    disabled={draft.routeMode === 'explicit_group'}
                    aria-label="添加上游通道"
                    value=""
                    options={availableConns}
                    translateLabels={false}
                    onValueChange={(connId) => {
                      const connection = connById.get(connId);
                      if (!connection) return;
                      patch((prev) => ({
                        channels: [
                          ...prev.channels,
                          {
                            id: crypto.randomUUID(),
                            connId,
                            accountId: connection.accountId,
                            tokenId: connection.tokenId,
                            oauthRouteUnitId: null,
                            sourceModel: connection.sourceModel,
                            sortOrder: prev.channels.length,
                            weight: 10,
                            priority: 0,
                            on: true,
                          },
                        ],
                      }));
                    }}
                    placeholder="添加通道 · 按连接名或站点搜索…"
                    searchPlaceholder="搜索上游连接或所属站点…"
                    emptyText="所有连接均已添加或无匹配项"
                  />

                  {draft.channels.length === 0 ? (
                    <div className="flex flex-col items-center rounded-surface-sm border border-dashed border-separator bg-fill-faint/60 p-6 text-center">
                      <PiMascot state="idle" size={56} />
                      <p className="mt-2 text-sm font-medium">还没有配置上游通道</p>
                      <p className="mt-1 text-xs text-muted-foreground">
                        从上方下拉选择一条或多条连接，为模型建立调度线路。
                      </p>
                    </div>
                  ) : (
                    <ChannelPriorityBoard
                      channels={draft.channels}
                      strategy={draft.strategy}
                      compact
                      onReorder={(nextChannels) => {
                        if (draft.routeMode === 'pattern') patch({ channels: nextChannels });
                      }}
                      renderChannel={({ channel: ch, isDragging }) => {
                        const conn = connById.get(ch.connId);
                        const share = channelDisplayShare(draft, ch, state.connections);
                        const connDisabled = conn?.status !== 'ok';
                        const chKey = ch.id ?? ch.connId;
                        const sliderMax = Math.max(100, sliderCaps[chKey] ?? 100, ch.weight);

                        return (
                          <Card
                            material={isDragging ? 'thick' : 'regular'}
                            size="sm"
                            elevation={isDragging ? 'raised' : 'flat'}
                            className={cn(
                              'gap-3 py-3 transition-colors hover:border-primary/30',
                              !ch.on && 'opacity-70',
                              isDragging && 'border-primary/50',
                            )}
                          >
                            <CardContent className="space-y-3">
                              <div className="flex items-start justify-between gap-3">
                                <div className="flex min-w-0 items-center gap-2.5">
                                  <span
                                    className={cn(
                                      'size-2 shrink-0 rounded-full',
                                      conn ? STATUS_META[conn.status].dotClass : 'bg-destructive',
                                    )}
                                  />
                                  <div className="min-w-0">
                                    <p title={conn?.name} className="truncate text-sm font-medium">
                                      {conn ? <span translate="no">{conn.name}</span> : '连接已移除'}
                                    </p>
                                    <p title={conn?.site ?? String(ch.connId)} className="truncate text-xs text-muted-foreground">
                                      <span translate="no">{conn?.site ?? ch.connId}</span>
                                      {conn && (
                                        <>
                                          {' · '}{conn.tokenId ? 'API Key' : '账号 / OAuth'}
                                          {conn.latency > 0 ? ` · ${formatDurationMs(conn.latency)}` : ''}
                                        </>
                                      )}
                                    </p>
                                  </div>
                                </div>

                                <div className="flex shrink-0 items-center gap-2">
                                  <Badge
                                    variant={share.inActiveTier ? 'tinted' : 'secondary'}
                                    className="font-mono text-xs tabular-nums"
                                  >
                                    {draft.strategy === 'weighted'
                                      ? `${Math.round(share.pct)}%`
                                      : `P${ch.priority ?? 0}`}
                                  </Badge>
                                  <Switch
                                    aria-label={`启用通道 ${conn?.name ?? ch.connId}`}
                                    disabled={draft.routeMode === 'explicit_group'}
                                    checked={ch.on}
                                    onCheckedChange={(on) =>
                                      patchChannelByConnId(ch.connId, { on })
                                    }
                                  />
                                  <ConfirmationPopover>
                                    <ConfirmationPopoverTrigger asChild>
                                      <Button
                                        type="button"
                                        variant="ghost"
                                        size="icon-xs"
                                        aria-label={`移除通道 ${conn?.name ?? ch.connId}`}
                                      >
                                        <Trash2 />
                                      </Button>
                                    </ConfirmationPopoverTrigger>
                                    <ConfirmationPopoverContent
                                      align="end"
                                      title="移除这条通道？"
                                      description={<>将 <span translate="no">{conn?.name ?? ch.connId}</span> 从当前路由中移除，不影响连接本身。</>}
                                      confirmLabel="移除"
                                      cancelLabel="取消"
                                      onConfirm={() =>
                                        patch((prev) => ({
                                          channels: prev.channels.filter(
                                            (item) => item.connId !== ch.connId,
                                          ),
                                        }))
                                      }
                                    />
                                  </ConfirmationPopover>
                                </div>
                              </div>

                              {/* 权重 Slider + 优先级 Stepper */}
                              <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_auto] sm:items-end">
                                <div className="space-y-1.5">
                                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                                    <span>
                                      权重
                                      {draft.strategy !== 'weighted' && '（仅权重随机生效）'}
                                    </span>
                                    <span className="font-mono font-medium text-foreground tabular-nums">
                                      {ch.weight}
                                    </span>
                                  </div>
                                  <div className="flex items-center gap-2.5">
                                    <Slider
                                      aria-label={`${conn?.name ?? ch.connId} 权重`}
                                      value={[ch.weight]}
                                      min={0}
                                      max={sliderMax}
                                      step={1}
                                      valueBubble
                                      disabled={!ch.on || draft.strategy !== 'weighted'}
                                      onValueChange={([w]) =>
                                        patchChannelByConnId(ch.connId, {
                                          weight: w ?? 0,
                                        })
                                      }
                                    />
                                    <Input
                                      type="number"
                                      min={0}
                                      aria-label={`${conn?.name ?? ch.connId} 权重数值`}
                                      value={ch.weight}
                                      disabled={!ch.on || draft.strategy !== 'weighted'}
                                      onChange={(e) => {
                                        const parsed = Number(e.target.value);
                                        const nextWeight =
                                          Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
                                        if (nextWeight > sliderMax) {
                                          setSliderCaps((prev) => ({
                                            ...prev,
                                            [chKey]: nextWeight,
                                          }));
                                        }
                                        patchChannelByConnId(ch.connId, {
                                          weight: nextWeight,
                                        });
                                      }}
                                      // 按位数加宽且不被滑块挤压，长权重也能完整显示；三位以内保持原宽度。
                                      style={{ width: `max(4rem, calc(${String(ch.weight).length}ch + 2.5rem))` }}
                                      className="h-8 shrink-0 px-2 text-center font-mono text-xs tabular-nums md:text-xs"
                                    />
                                  </div>
                                </div>

                                <div className="flex items-center justify-between gap-2.5 sm:flex-col sm:items-end sm:gap-1.5">
                                  <span className="text-xs text-muted-foreground">
                                    优先级{' '}
                                    <strong className="font-mono text-foreground">
                                      P{ch.priority ?? 0}
                                    </strong>
                                  </span>
                                  <Stepper
                                    size="sm"
                                    aria-label={`${conn?.name ?? ch.connId} 优先级`}
                                    value={ch.priority ?? 0}
                                    min={0}
                                    max={9}
                                    disabled={draft.strategy === 'round_robin'}
                                    formatValue={(v) => `P${v}`}
                                    onValueChange={(priority) =>
                                      patchChannelByConnId(ch.connId, {
                                        priority,
                                      })
                                    }
                                  />
                                </div>
                              </div>

                              {conn && connDisabled && (
                                <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[var(--cb-warn-soft)] px-3 py-2 text-xs text-[var(--cb-warn)]">
                                  <span>上游连接当前已停用，保存后暂不会参与真实调度</span>
                                  <Button
                                    type="button"
                                    size="xs"
                                    variant="secondary"
                                    onClick={() => {
                                      void mutate({
                                        type: 'connection.toggle',
                                        ids: [conn.id],
                                        enabled: true,
                                      });
                                    }}
                                  >
                                    <Power />
                                    启用此连接
                                  </Button>
                                </div>
                              )}
                            </CardContent>
                          </Card>
                        );
                      }}
                    />
                  )}
                </div>
              </TabsContent>

              <TabsContent value="simulate" className="mt-4 space-y-4">
                <Label htmlFor="route-test-model">用于模拟的请求模型</Label>
                <Input
                  id="route-test-model"
                  value={testModel}
                  onChange={(event) => {
                    simulation.current?.abort();
                    setTestModel(event.target.value);
                    setSimResult(null);
                  }}
                />
                <Card material="regular" size="sm" elevation="flat">
                  <CardContent className="space-y-3">
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-3">
                        <PiMascot
                          state={
                            draft.enabled === false || eligible.length === 0
                              ? 'warning'
                              : simResult && simResult.eligible.length > 0
                                ? 'success'
                                : 'idle'
                          }
                          size={44}
                          follow
                        />
                        <div className="min-w-0">
                          <p className="truncate text-sm font-semibold">
                            {draft.enabled === false
                              ? '当前草稿处于停用状态'
                              : eligible.length > 0
                                ? `共 ${eligible.length} 条可用候选通道`
                                : '当前草稿无可用通道'}
                          </p>
                          <p className="mt-0.5 text-xs text-muted-foreground">
                            基于当前草稿与实时连接状态抽样，不发起真实网络探测
                          </p>
                        </div>
                      </div>
                      <Badge variant="outline" className="shrink-0">
                        {STRATEGIES[draft.strategy].label}
                      </Badge>
                    </div>

                    {/* 一键修复阻塞项 */}
                    <div className="flex flex-wrap gap-2">
                      {draft.enabled === false && (
                        <Button
                          type="button"
                          size="xs"
                          variant="tinted"
                          onClick={() => patch({ enabled: true })}
                        >
                          <Power />
                          在草稿中启用路由
                        </Button>
                      )}
                      {disabledConnIds.length > 0 && (
                        <Button
                          type="button"
                          size="xs"
                          variant="tinted"
                          onClick={() => {
                            void mutate({
                              type: 'connection.toggle',
                              ids: disabledConnIds,
                              enabled: true,
                            });
                          }}
                        >
                          <Power />
                          启用 {disabledConnIds.length} 条关联连接
                        </Button>
                      )}
                    </div>

                    <div className="flex flex-wrap gap-2 pt-1">
                      <Button
                        type="button"
                        size="sm"
                        disabled={simulating}
                        onClick={() => void runSimulation(1)}
                      >
                        <Play />
                        单次选路
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="secondary"
                        disabled={simulating}
                        onClick={() => void runSimulation(100)}
                      >
                        <Repeat />
                        抽样 100 次
                      </Button>
                    </div>
                  </CardContent>
                </Card>

                {simResult && (
                  <div className="space-y-2 text-xs text-muted-foreground">
                    <p>服务端候选概率模拟 · {simResult.snapshotAt}</p>
                    {simResult.decision.summary.map((line, index) => (
                      <p key={index}>{line}</p>
                    ))}
                    {simResult.decision.candidates.map((candidate) => (
                      <p key={candidate.channelId}>
                        <span translate="no">{candidate.username} / {candidate.tokenName} / {candidate.sourceModel}</span>：
                        {candidate.probability}% · {candidate.reason}
                      </p>
                    ))}
                  </div>
                )}
                {simResult && (
                  <Card material="regular" size="sm" elevation="flat">
                    <CardContent className="space-y-3">
                      {simResult.eligible.length === 0 ? (
                        <div className="flex items-center gap-3">
                          <PiMascot state="error" size={42} />
                          <p className="text-sm text-destructive-ink">
                            没有满足条件的可用通道，请求将无法分发。请确认路由、通道与关联连接均已启用。
                          </p>
                        </div>
                      ) : simResult.runs === 1 ? (
                        <div className="flex items-center gap-3">
                          <PiMascot state="success" size={44} hop />
                          <div className="min-w-0">
                            <p className="text-xs text-muted-foreground">本次命中上游通道</p>
                            <p translate="no" className="truncate text-sm font-semibold">
                              {connById.get(simResult.lastPickedConnId ?? '')?.name ??
                                simResult.lastPickedConnId}
                            </p>
                          </div>
                        </div>
                      ) : (
                        <>
                          <div className="flex items-center justify-between gap-2 text-xs text-muted-foreground">
                            <span className="inline-flex items-center gap-2 font-medium text-foreground">
                              <PiMascot state="success" size={32} hop />
                              100 次抽样命中分布
                            </span>
                            <span className="tabular-nums">
                              共 {simResult.eligible.length} 个候选通道
                            </span>
                          </div>
                          <BarList
                            data={simBarData}
                            max={simResult.runs}
                            valueFormat={(v) => `${v} 次 (${v}%)`}
                          />
                        </>
                      )}
                    </CardContent>
                  </Card>
                )}
              </TabsContent>
            </Tabs>
          </SheetBody>

          <SheetFooter className="flex-row items-center justify-between border-t border-separator">
            <Button type="button" variant="ghost" onClick={requestClose}>
              取消
            </Button>
            <Button type="button" disabled={saving} onClick={() => void handleSave()}>
              <Save />
              {create ? '创建路由' : '保存配置'}
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>

      <AlertDialog open={discardOpen} onOpenChange={setDiscardOpen}>
        <AlertDialogContent className="gap-3.5 ring-1 ring-warning/35 data-[size=default]:sm:max-w-[26rem]">
          <AlertDialogHeader>
            <div className="flex items-center gap-3.5">
              <PiMascot state="warning" size={44} />
              <div className="min-w-0 flex-1 space-y-1">
                <AlertDialogTitle className="text-base">有未保存的修改</AlertDialogTitle>
                <AlertDialogDescription className="text-xs leading-relaxed">
                  关闭后当前路由的未保存改动将丢失，是否放弃修改？
                </AlertDialogDescription>
              </div>
            </div>
          </AlertDialogHeader>
          <AlertDialogFooter className="pt-1">
            <AlertDialogCancel size="sm">继续编辑</AlertDialogCancel>
            <AlertDialogAction size="sm" variant="destructive" onClick={onClose}>
              放弃修改
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
