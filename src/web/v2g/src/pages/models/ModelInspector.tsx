import { formatDurationMs } from '../../../../domain/displayFormat';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowUpRight, Check, Copy, GitBranch, Plus } from 'lucide-react';
import { toast } from '@/components/ui/toast';
import { Badge } from '@/components/ui/primitives';
import { BarList } from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/primitives';
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/primitives';
import {
  GroupedList,
  GroupedListContent,
  GroupedListDescription,
  GroupedListHeader,
  GroupedListItem,
  GroupedListTitle,
  GroupedListValue,
} from '@/components/ui/primitives';
import { SearchField } from '@/components/ui/controls';
import {
  Sheet,
  SheetBody,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/overlays';
import { Switch } from '@/components/ui/controls';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/controls';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { PiMascot } from '@/components/shared/PiMascot';
import { formatMoney, formatPrice } from '@/lib/modelPresentation';
import { STATUS_META } from '@/types';
import type { ModelsResources, ModelView } from './useModelsResources';
import { cn } from '@/lib/utils';

export function ModelInspector({
  model,
  resources,
  onClose,
}: {
  model: ModelView;
  resources: ModelsResources;
  onClose: () => void;
}) {
  const { routesByModelId, modelAccess, toggleAccounts, saving } = resources;
  const navigate = useNavigate();
  const [connQuery, setConnQuery] = useState('');
  const [copied, setCopied] = useState(false);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    },
    [],
  );

  const access = modelAccess.get(model.id);
  const allConns = access?.connections ?? [];
  const filteredConns = useMemo(() => {
    const q = connQuery.trim().toLowerCase();
    if (!q) return allConns;
    return allConns.filter((c) =>
      `${c.name} ${c.site} ${c.platform ?? ''} ${c.id}`.toLowerCase().includes(q),
    );
  }, [allConns, connQuery]);

  const matchingRoutes = useMemo(
    () => routesByModelId.get(model.id) ?? [],
    [routesByModelId, model.id],
  );
  const hasExactRoute = matchingRoutes.some((r) => r.modelPattern === model.id);

  const copyId = async () => {
    try {
      await navigator.clipboard.writeText(model.id);
    } catch {
      toast.error('未能访问剪贴板，请手动复制');
      return;
    }
    setCopied(true);
    toast.success(`已复制模型 ID：${model.id}`);
    if (copyTimerRef.current !== null) {
      window.clearTimeout(copyTimerRef.current);
    }
    copyTimerRef.current = window.setTimeout(() => {
      setCopied(false);
      copyTimerRef.current = null;
    }, 1400);
  };

  const toggleAllOffering = (enabled: boolean) => {
    const ids = allConns.map((c) => c.id);
    if (!ids.length) return;
    void toggleAccounts(ids, enabled);
  };

  return (
    <Sheet open onOpenChange={(open) => !open && onClose()}>
      <SheetContent closeLabel="关闭模型详情" className="sm:data-[side=right]:max-w-[42rem]">
        <SheetHeader className="pb-2">
          <div className="flex items-start gap-3.5">
            <BrandAvatar model={model.id} size={46} framed />
            <div className="min-w-0 flex-1">
              <SheetTitle translate="no" className="truncate text-lg">{model.name}</SheetTitle>
              <SheetDescription className="mt-1 flex flex-wrap items-center gap-2">
                <span>{model.provider}</span>
                <span>·</span>
                <Button size="xs" variant="secondary"
                  type="button"
                  onClick={copyId}
                  className="font-mono"
                >
                  <span translate="no" className="max-w-52 truncate">{model.id}</span>
                  {copied ? (
                    <Check className="size-3 text-success" />
                  ) : (
                    <Copy className="size-3 text-muted-foreground" />
                  )}
                </Button>
              </SheetDescription>
            </div>
          </div>

          <div className="mt-3 flex flex-wrap items-center gap-2">
            {allConns.length > 0 ? (
              <Badge variant={access && access.activeCount > 0 ? 'tinted' : 'secondary'}>
                <span
                  className={cn(
                    'size-1.5 rounded-full',
                    access && access.activeCount > 0 ? 'bg-success' : 'bg-muted-foreground/50',
                  )}
                />
                {allConns.length} 条连接 · {access?.sites.size ?? 0} 个站点
                {access && access.activeCount > 0
                  ? `（${access.activeCount} 已启用）`
                  : '（均已停用）'}
              </Badge>
            ) : (
              <Badge variant="secondary">未接入任何连接</Badge>
            )}
            <Badge variant={matchingRoutes.length > 0 ? 'outline' : 'secondary'}>
              <GitBranch className="size-3" />
              {matchingRoutes.length > 0 ? `${matchingRoutes.length} 条匹配路由` : '暂无路由规则'}
            </Badge>
          </div>
        </SheetHeader>

        <SheetBody className="space-y-5 pb-4">
          <Tabs defaultValue="overview" className="w-full">
            <TabsList className="w-full">
              <TabsTrigger value="overview" className="flex-1">
                规格与接入 ({allConns.length})
              </TabsTrigger>
              <TabsTrigger value="routes" className="flex-1">
                关联路由 ({matchingRoutes.length})
              </TabsTrigger>
            </TabsList>

            <TabsContent value="overview" className="mt-4 space-y-5">
              {allConns.length > 0 && (access?.activeCount ?? 0) === 0 && (
                <div className="flex items-center justify-between gap-3 rounded-2xl bg-[var(--cb-warn-soft)] px-3.5 py-3 text-xs">
                  <div className="flex min-w-0 items-center gap-2.5">
                    <PiMascot state="warning" size={36} />
                    <div className="min-w-0">
                      <p className="font-semibold text-[var(--cb-warn)]">
                        提供此模型的 {allConns.length} 条连接当前均已停用
                      </p>
                      <p className="mt-0.5 text-[var(--cb-muted)]">
                        启用后即可在路由调度与选路模拟中实时生效
                      </p>
                    </div>
                  </div>
                  <Button
                    type="button"
                    size="xs"
                    variant="secondary"
                    className="shrink-0"
                    onClick={() => toggleAllOffering(true)}
                  >
                    全部启用
                  </Button>
                </div>
              )}

              <GroupedList>
                <GroupedListHeader>模型规格</GroupedListHeader>
                <GroupedListContent>
                  <GroupedListItem>
                    <GroupedListTitle>上下文窗口</GroupedListTitle>
                    <GroupedListValue className="font-mono text-foreground">
                      {model.ctx || '未记录'}
                    </GroupedListValue>
                  </GroupedListItem>
                  <GroupedListItem>
                    <GroupedListTitle>输入价格 (/ 1M Tokens)</GroupedListTitle>
                    <GroupedListValue className="font-mono text-foreground">
                      {formatPrice(model.input)}
                    </GroupedListValue>
                  </GroupedListItem>
                  <GroupedListItem>
                    <GroupedListTitle>输出价格 (/ 1M Tokens)</GroupedListTitle>
                    <GroupedListValue className="font-mono text-foreground">
                      {formatPrice(model.output)}
                    </GroupedListValue>
                  </GroupedListItem>
                  <GroupedListItem>
                    <GroupedListTitle>能力标签</GroupedListTitle>
                    <div className="flex flex-wrap justify-end gap-1.5">
                      {model.tags.length > 0 ? (
                        model.tags.map((tag) => (
                          <Badge key={tag} variant="secondary">
                            {tag}
                          </Badge>
                        ))
                      ) : (
                        <span className="text-xs text-muted-foreground">快照未记录</span>
                      )}
                    </div>
                  </GroupedListItem>
                </GroupedListContent>
              </GroupedList>

              {model.detail.description && (
                <p translate="no" className="text-sm text-muted-foreground">{model.detail.description}</p>
              )}
              <GroupedList>
                <GroupedListHeader>价格来源与计价单位</GroupedListHeader>
                <GroupedListContent>
                  {model.detail.pricingSources.flatMap((source) =>
                    Object.entries(source.groupPricing).map(([group, price]) => (
                      <GroupedListItem key={`${source.accountId}:${group}`}>
                        <GroupedListTitle>
                          <span translate="no">{source.siteName} · {source.username ?? source.accountId}</span>
                          <GroupedListDescription>
                            <span translate="no">{group}</span> · {price.quotaType === 0 ? '每百万 Token' : '每次调用'}
                          </GroupedListDescription>
                        </GroupedListTitle>
                        <GroupedListValue className="font-mono text-xs">
                          {price.quotaType === 0
                            ? `输入 ${formatPrice(price.inputPerMillion)} / 输出 ${formatPrice(price.outputPerMillion)}`
                            : formatPrice(price.perCallTotal)}
                        </GroupedListValue>
                      </GroupedListItem>
                    )),
                  )}
                  {model.detail.pricingSources.length === 0 && (
                    <GroupedListItem>
                      <GroupedListDescription>
                        暂无已知价格，实际费用以服务端账务为准。
                      </GroupedListDescription>
                    </GroupedListItem>
                  )}
                </GroupedListContent>
              </GroupedList>
              <p className="text-xs text-muted-foreground">
                规格来源：
                {model.detail.contextSources?.length
                  ? model.detail.contextSources
                      .map((source) => `账号 ${source.accountId}`)
                      .join('、')
                  : '未知'}
                。启停作用于整个账号及其全部模型。
              </p>
              <div className="space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2 px-1">
                  <h3 className="text-sm font-semibold text-muted-foreground">
                    提供该模型的上游连接
                  </h3>
                  {allConns.length > 0 && (
                    <div className="flex items-center gap-1.5">
                      {access && access.activeCount < allConns.length && (
                        <Button
                          type="button"
                          variant="tinted"
                          size="xs"
                          onClick={() => toggleAllOffering(true)}
                        >
                          全部启用
                        </Button>
                      )}
                      {access && access.activeCount > 0 && (
                        <Button
                          type="button"
                          variant="ghost"
                          size="xs"
                          onClick={() => toggleAllOffering(false)}
                        >
                          全部停用
                        </Button>
                      )}
                    </div>
                  )}
                </div>

                {(allConns.length > 5 || connQuery.length > 0) && (
                  <SearchField
                    value={connQuery}
                    onValueChange={setConnQuery}
                    placeholder="按连接名或站点筛选…"
                    showCancel="never"
                  />
                )}

                {filteredConns.length === 0 ? (
                  <Empty className="rounded-2xl border border-[var(--cb-line)] bg-[var(--cb-surface-2)] py-8">
                    <PiMascot state={allConns.length === 0 ? 'idle' : 'warning'} size={56} />
                    <EmptyHeader>
                      <EmptyTitle>
                        {allConns.length === 0 ? '暂无接入连接' : '没有匹配的连接'}
                      </EmptyTitle>
                      <EmptyDescription>
                        {allConns.length === 0
                          ? '当前快照中没有上游连接声明支持此模型。'
                          : '试试调整搜索关键词。'}
                      </EmptyDescription>
                    </EmptyHeader>
                  </Empty>
                ) : (
                  <GroupedList>
                    <GroupedListContent>
                      {filteredConns.map((conn) => {
                        const status = STATUS_META[conn.status];
                        return (
                          <GroupedListItem key={conn.id}>
                            <span className={cn('size-2 shrink-0 rounded-full', status.dotClass)} />
                            <GroupedListTitle>
                              <span translate="no" className="truncate font-medium">{conn.name}</span>
                              <GroupedListDescription className="truncate">
                                <span translate="no">{conn.site}</span> · {conn.type}
                                {conn.latency !== null ? ` · ${formatDurationMs(conn.latency)}` : ''} · 余额{' '}
                                {conn.balance === null ? '未记录' : formatMoney(conn.balance)}
                              </GroupedListDescription>
                            </GroupedListTitle>
                            <Switch
                              aria-label={`启用连接 ${conn.name}`}
                              checked={conn.status === 'ok'}
                              disabled={saving}
                              onCheckedChange={(enabled) => void toggleAccounts([conn.id], enabled)}
                            />
                          </GroupedListItem>
                        );
                      })}
                    </GroupedListContent>
                  </GroupedList>
                )}
              </div>
            </TabsContent>

            <TabsContent value="routes" className="mt-4 space-y-3">
              {matchingRoutes.length === 0 ? (
                <Empty className="rounded-2xl border border-[var(--cb-line)] bg-[var(--cb-surface-2)] py-10">
                  <PiMascot state="idle" size={62} />
                  <EmptyHeader>
                    <EmptyTitle>尚未配置路由规则</EmptyTitle>
                    <EmptyDescription>
                      为此模型新建一条路由，配置上游通道权重与优先级策略。
                    </EmptyDescription>
                  </EmptyHeader>
                  <Button
                    type="button"
                    onClick={() =>
                      navigate(`/routes?create=1&model=${encodeURIComponent(model.id)}`)
                    }
                  >
                    <Plus />
                    为此模型新建路由
                  </Button>
                </Empty>
              ) : (
                <>
                  {matchingRoutes.map((route) => {
                    const isRegex = route.modelPattern.startsWith('re:');
                    const strategyLabel =
                      route.routingStrategy === 'round_robin'
                        ? '轮询'
                        : route.routingStrategy === 'stable_first'
                          ? '稳定优先'
                          : '加权选择';
                    const barItems = [
                      { key: 'enabled', name: '已启用通道', value: route.enabledChannelCount },
                      {
                        key: 'disabled',
                        name: '已停用通道',
                        value: route.channelCount - route.enabledChannelCount,
                      },
                    ];
                    return (
                      <Card key={route.id} material="regular" size="sm" elevation="flat">
                        <CardContent className="space-y-3">
                          <div className="flex items-start justify-between gap-3">
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <p translate="no" className="truncate font-semibold">
                                  {route.displayName || route.modelPattern}
                                </p>
                                {isRegex && <Badge variant="tinted">正则</Badge>}
                                <Badge variant="outline">{strategyLabel}</Badge>
                                <Badge variant={route.enabled ? 'tinted' : 'secondary'}>
                                  {route.enabled ? '已启用配置' : '已停用'}
                                </Badge>
                              </div>
                              <p translate="no" className="mt-1 truncate font-mono text-xs text-muted-foreground">
                                {route.modelPattern}
                              </p>
                            </div>
                            <Button
                              type="button"
                              size="xs"
                              variant="secondary"
                              onClick={() =>
                                navigate(`/routes?edit=${encodeURIComponent(route.id)}`)
                              }
                            >
                              编辑
                              <ArrowUpRight />
                            </Button>
                          </div>

                          {barItems.length > 0 && (
                            <BarList
                              data={barItems}
                              max={Math.max(1, route.channelCount)}
                              valueFormat={(v) => `${v} 条`}
                            />
                          )}
                        </CardContent>
                      </Card>
                    );
                  })}

                  {!hasExactRoute && (
                    <Button
                      type="button"
                      variant="secondary"
                      className="w-full"
                      onClick={() =>
                        navigate(`/routes?create=1&model=${encodeURIComponent(model.id)}`)
                      }
                    >
                      <Plus />
                      创建此模型的精确路由
                    </Button>
                  )}
                </>
              )}
            </TabsContent>
          </Tabs>
        </SheetBody>

        <SheetFooter className="flex-row items-center justify-between border-t border-separator">
          <Button type="button" variant="ghost" onClick={onClose}>
            关闭
          </Button>
          <Button
            type="button"
            onClick={() => {
              if (matchingRoutes.length > 0) {
                navigate(`/routes?edit=${encodeURIComponent(matchingRoutes[0]!.id)}`);
              } else {
                navigate(`/routes?create=1&model=${encodeURIComponent(model.id)}`);
              }
            }}
          >
            <GitBranch />
            {matchingRoutes.length > 0 ? '编辑关联路由' : '创建路由'}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  );
}
