import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Plus } from 'lucide-react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { toast } from '@/components/ui/toast';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { CORBEL_CALM } from '@/components/ui/corbel-dashboard';
import { Input, SegmentedControl, SegmentedControlItem } from '@/components/ui/controls';
import { cn } from '@/lib/utils';
import { ErrorText } from '@/components/shared/ErrorText';
import { inTurn } from '@/components/shared/inTurn';
import { Choice, Editor, Facts, Field, FormSection, GuardedLink } from '@/components/shared/ManagementUi';
import { ModelPicker } from '@/components/shared/ModelPicker';
import { Money } from '@/components/shared/Money';
import { RowFailure } from '@/components/shared/RowFailure';
import { flipPicked } from '@/components/shared/useSwitches';
import { RouteChannels } from './RouteChannels';
import { SourceRoutes } from './SourceRoutes';
import { NO_ICON, RouteAvatar, brandIconValue } from './RouteAvatar';
import { getAllBrands } from '../../../../components/brandRegistry';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import {
  ACCOUNT_STATES,
  ROUTE_MODES,
  buildChannelPriorityBuckets,
  channelName,
  isReachable,
  modeOf,
  routeKind,
  validateRoute,
  type RouteChannel,
  type RouteConnection,
  type RouteIssue,
  type RouteItem,
  type RouteMode,
} from './routePresentation';
import { useRoutePreview } from './useRoutePreview';
import { persistRouteDraft, RouteSaveError, type RoutesResources } from './useRoutesResources';
import { api, type RouteDraftPreview } from '../../../../api';
import { previewProtocolOptions } from '../../../../domain/protocolRouting';
import { getAuthSession } from '../../../../authSession';
import { isAbortError } from '../../../../components/useAsyncResource';
import { setSiteModelsDisabled, useResourceAction } from '../management/resourceQueries';
import { createUuid } from '../../../../browser';
import { siteBeside } from '../../../../domain/connectionLabel';
import { formatCompactNumber } from '../../../../domain/displayFormat';
import { useI18n } from '../../../../i18n';
import { invalidateDomains, useDomainResource } from '@/app/domainResources';

type MatchMode = 'model' | 'glob' | 'regex' | 'group';

const ICON_OPTIONS = [
  { value: '', label: '按模型名识别' },
  { value: NO_ICON, label: '不显示' },
  ...getAllBrands().map((brand) => ({
    value: brandIconValue(brand),
    label: brand.name,
    icon: <BrandAvatar brand={brand} size={16} />,
  })),
];

/** 会保存的内容。和打开时一样，就是没有改过。 */
function signatureOf(route: RouteItem): string {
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

/** 刚加进来、还没有保存过的通道。 */
const newChannel = (connection: RouteConnection, id: string, sortOrder: number): RouteChannel => ({
  id,
  connId: connection.id,
  accountId: connection.accountId,
  tokenId: connection.tokenId,
  oauthRouteUnitId: null,
  sourceModel: connection.sourceModel,
  sortOrder,
  weight: 10,
  priority: 0,
  on: true,
});

const isExact = (modelId: string) => !modelId.startsWith('re:') && !/[?*]/.test(modelId);

type MatchDraft = { mode: MatchMode; exact: string; glob?: string; regex: string };

/** 同一条路由刷新时只更新当前匹配方式，其他方式下填过的内容留着。 */
function typedOf({ modelId }: RouteItem, previous?: MatchDraft): MatchDraft {
  const fields = previous ?? { exact: '', regex: '' };
  if (modelId.startsWith('re:')) return { ...fields, mode: 'regex', regex: modelId.slice(3) };
  if (!isExact(modelId)) return { ...fields, mode: 'glob', glob: modelId };
  return { ...fields, mode: 'model', exact: modelId };
}

export function RouteInspector({
  initial,
  create,
  resources,
  onClose,
}: {
  initial: RouteItem;
  create: boolean;
  resources: RoutesResources;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const { resource, routes, accounts, connById, connectionSwitches } = resources;
  const operation = useRef<AbortController | null>(null);
  const exclusion = useResourceAction({ floating: true });
  const [saving, setSaving] = useState(false);
  useEffect(() => () => operation.current?.abort(), []);
  /** 打开时的样子。`from` 是读到的那一份，读到新的才跟着换。 */
  const [opened, setOpened] = useState({ from: initial, route: initial, connById });
  const [draft, setDraft] = useState(initial);
  const [typed, setTyped] = useState(() => typedOf(initial));
  // 新建时手动删光预填通道也算改动。换模型后若还留着手动添加的其他来源，也按草稿保存。
  const [editedChannels, setEditedChannels] = useState(false);
  const taken = editedChannels || draft.channels.length > 0;
  const manageChannels = !create || taken;
  const changed = (create && taken) || signatureOf(draft) !== signatureOf(opened.route);
  // 没有改过时，重新读到什么就显示什么；改过的留着，等保存。
  if (initial !== opened.from && !changed && !saving) {
    setOpened({ from: initial, route: initial, connById });
    setDraft(initial);
    setTyped(typedOf(initial, typed));
  }
  const [error, setError] = useState<string | Error>();
  const [issue, setIssue] = useState<RouteIssue | null>(null);
  const fieldId = useId();
  const [testModel, setTestModel] = useState(initial.matchedModelIds[0] ?? '');
  const [protocol, setProtocol] = useState<RouteDraftPreview['protocol']>();

  /** 在这里拨过、还没有保存完的开关。保存路由和计算占比都要等它们。 */
  const pending = useRef<Promise<unknown>>(Promise.resolve());
  const track = (job: Promise<unknown>) => {
    pending.current = Promise.allSettled([pending.current, job]);
  };
  const settled = useCallback(() => pending.current, []);

  const patch = useCallback(
    (value: Partial<RouteItem> | ((prev: RouteItem) => Partial<RouteItem>)) => {
      setDraft((prev) => ({ ...prev, ...(typeof value === 'function' ? value(prev) : value) }));
      setError(undefined);
      setIssue(null);
    },
    [],
  );

  const setModelOrGlob = useCallback(
    (modelId: string) => {
      setTyped((prev) => prev.mode === 'glob' ? { ...prev, glob: modelId } : { ...prev, exact: modelId });
      patch((prev) => ({
        modelId,
        // 新建时换了模型，按原来的模型加的通道就用不上了。
        ...(create && { channels: prev.channels.filter(({ sourceModel }) => sourceModel !== prev.modelId) }),
      }));
      setEditedChannels(false);
    },
    [create, patch],
  );

  const setMode = (mode: RouteMode) => {
    const { strategy, preset } = opened.route;
    patch(
      // 换回打开时的那一种，就当没有改过。
      mode === modeOf(opened.route)
        ? { strategy, preset }
        : mode === 'cost' || mode === 'weighted'
          ? { strategy: 'weighted', preset: mode === 'cost' ? 'cost' : 'balanced' }
          : { strategy: mode, preset: undefined },
    );
  };

  // 第一次写通配符时可以从当前模型名接着改。
  const glob = typed.glob ?? typed.exact;
  const switchMode = (mode: MatchMode) => {
    setTyped((prev) => ({ ...prev, mode }));
    patch({
      routeMode: mode === 'group' ? 'explicit_group' : 'pattern',
      modelId: mode === 'regex' ? `re:${typed.regex}` : mode === 'glob' ? glob : typed.exact,
    });
  };

  const grouped = draft.routeMode === 'explicit_group';
  const patterned = !grouped && (typed.mode === 'glob' || typed.mode === 'regex');
  const matching = useDomainResource(
    ['models'],
    (signal) => api.matchRouteModels(draft.modelId, { signal }),
    { resourceKey: draft.modelId, enabled: patterned },
  );
  const matched = patterned ? matching.data : null;
  const patternError = matching.loading ? undefined : matched?.error;
  const latest = useRef({ draft, manageChannels, patternError });
  useLayoutEffect(() => {
    latest.current = { draft, manageChannels, patternError };
  }, [draft, manageChannels, patternError]);
  /** 规则匹配到的模型。还没有重新匹配时，没改过规则的先用读到的。 */
  const matches = matched?.matches ?? (draft.modelId === opened.route.modelId ? opened.route.matchedModelIds : []);
  // 精确路由和合并路由只对应一个模型名，匹配规则要选一个模型才能算占比。
  const requestModel = grouped
    ? (draft.name ?? '').trim()
    : patterned
      ? ((matches.includes(testModel) ? testModel : matches[0]) ?? '')
      : draft.modelId;

  const candidates = useMemo(
    () => [...connById.values()].filter(({ id }) => id.startsWith('candidate:')),
    [connById],
  );
  /** 新建时选好模型，会自动加入的通道就先列出来，马上能看到请求怎么分，也能直接改。 */
  const planned = useMemo(
    () =>
      create && !taken && !grouped && isExact(draft.modelId)
        ? candidates
            .filter((connection) =>
              connection.sourceModel === draft.modelId && isReachable(connection, connection) && connection.offered,
            )
            .map((connection, index) =>
              newChannel(connection, `new:${connection.accountId}:${connection.tokenId ?? 'direct'}`, index),
            )
        : [],
    [create, taken, grouped, draft.modelId, candidates],
  );
  /** 自动加入的通道只供预览，手动调整后才由 setChannels 写入草稿。 */
  const shown = useMemo(
    () => (planned.length > 0 ? { ...draft, channels: planned } : draft),
    [draft, planned],
  );
  const setChannels = (next: (channels: RouteChannel[]) => RouteChannel[]) => {
    patch((prev) => ({ channels: next(prev.channels.length > 0 ? prev.channels : planned) }));
    setEditedChannels(true);
  };
  const preview = useRoutePreview({ route: shown, model: requestModel, protocol, connById, data: resource.data, settled });

  // 先列提供所选模型的连接，再按能否使用排序。
  const availableConns = useMemo(() => {
    const rank = (connection: RouteConnection) =>
      Number(connection.sourceModel !== draft.modelId) * 2 + Number(!isReachable(connection, connection));
    return candidates
      .filter(
        (c) =>
          !shown.channels.some(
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
        description: [
          siteBeside(c.name, c.site),
          isReachable(c, c) ? '' : c.expired ? t('凭据已失效') : t('已停用'),
        ]
          .filter(Boolean)
          .join('，'),
      }));
  }, [candidates, draft, shown, t]);

  /** 通道的连接。编辑期间通道在服务器上没有了，还按打开时的写，保存时会重新添加。 */
  const connectionOf = (channel: RouteChannel): RouteConnection | undefined => {
    const account = accounts.find(({ id }) => id === channel.accountId);
    const kept = account && opened.connById.get(channel.connId);
    const connection = connById.get(channel.connId) ?? (kept && { ...kept, ...ACCOUNT_STATES[account.status] });
    if (!connection || connection.tokenId === channel.tokenId) return connection;
    // 换过令牌还没有保存，按新的令牌写。
    const chosen = candidates.find(
      (item) => item.accountId === channel.accountId && item.tokenId === channel.tokenId,
    );
    return chosen ? { ...connection, tokenId: chosen.tokenId, token: chosen.token } : connection;
  };
  /** 通道实际调用的模型。匹配规则没有指定来源模型时不确定。 */
  const modelOf = (channel: RouteChannel) =>
    channel.sourceModel || (isExact(draft.modelId) ? draft.modelId : '');
  /** 同一个连接里能调用这个模型、并且没有被其他通道占用的令牌。 */
  const tokensFor = (channel: RouteChannel) =>
    candidates.flatMap((item) =>
      item.accountId === channel.accountId &&
      item.sourceModel === modelOf(channel) &&
      item.tokenId !== null &&
      !shown.channels.some(
        (other) =>
          other !== channel &&
          other.accountId === item.accountId &&
          other.tokenId === item.tokenId &&
          modelOf(other) === item.sourceModel,
      )
        ? [{ id: item.tokenId, name: item.token || `#${item.tokenId}` }]
        : [],
    );
  const addable = candidates.filter(
    (item) =>
      item.sourceModel === draft.modelId &&
      isReachable(item, item) &&
      availableConns.some((option) => option.value === item.id),
  );
  const addConnections = (connections: RouteConnection[]) =>
    setChannels((channels) => [
      ...channels,
      ...connections.map((connection, index) => newChannel(connection, createUuid(), channels.length + index)),
    ]);

  // 凭据失效的连接启用了也不能用，在通道里提示更新凭据。
  const stopped = accounts.filter(
    ({ id, status }) =>
      status === 'disabled' && shown.channels.some((channel) => channel.on && channel.accountId === id),
  );
  const enableStopped = () => {
    // 按钮随后就没有了，焦点移到第一条通道。
    document.getElementById(`${fieldId}-channels`)?.querySelector<HTMLElement>('[aria-expanded]')?.focus();
    track(flipPicked(connectionSwitches, stopped, true, (count) => `${count} 个连接`));
  };

  const siteOf = (channel: RouteChannel) => connectionOf(channel)?.record?.siteId;
  const excludeModel = async (siteId: number, model: string) => {
    const done = await exclusion.run(
      (options) => inTurn(() => setSiteModelsDisabled(siteId, [model], true, options)),
      ['sites', 'models', 'routes'],
      '模型已在这个站点禁用',
    );
    if (!done) return;
    // 这几条通道服务器已经删掉了，不算没有保存的改动。
    const remaining = (route: RouteItem): RouteItem => ({
      ...route,
      channels: route.channels.filter((channel) => siteOf(channel) !== siteId || modelOf(channel) !== model),
    });
    setOpened((prev) => ({ ...prev, route: remaining(prev.route) }));
    // settled() 的等待者可能先于这次渲染恢复，先把同一份移除结果交给保存操作。
    latest.current.draft = remaining(latest.current.draft);
    setDraft(remaining);
  };
  const excludeActionFor = (channel: RouteChannel) => {
    const siteId = siteOf(channel);
    const model = modelOf(channel);
    return siteId === undefined || !model || exclusion.busy ? undefined : () => track(excludeModel(siteId, model));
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

  const valid = ({ draft, patternError }: typeof latest.current) => {
    const missing = validateRoute(draft);
    if (missing) {
      setError(undefined);
      if (focusField(missing.field)) setIssue(missing);
      else setError(missing.message);
      return false;
    }
    // 规则写错的原因已经写在输入框下面。
    if (patternError) focusField('model');
    return !patternError;
  };
  const handleSave = async () => {
    if (operation.current || !valid(latest.current)) return;
    const controller = new AbortController();
    operation.current = controller;
    setSaving(true);
    setError(undefined);
    const session = getAuthSession();
    try {
      await settled();
      if (controller.signal.aborted || !valid(latest.current)) return;
      const { draft: latestDraft, manageChannels: manage } = latest.current;
      await persistRouteDraft(latestDraft, controller.signal, {
        manageChannels: manage,
        deferEnable: create && manage && latestDraft.routeMode !== 'explicit_group' && latestDraft.enabled !== false,
      });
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

  const modeControl = (create || !grouped) && (
    <SegmentedControl
      value={typed.mode}
      onValueChange={(mode) => switchMode(mode as MatchMode)}
      size="sm"
      aria-label="匹配方式"
      className="grow"
    >
      <SegmentedControlItem value="model" className="max-md:px-1.5">
        指定模型
      </SegmentedControlItem>
      <SegmentedControlItem value="glob" className="max-md:px-1.5">
        通配符
      </SegmentedControlItem>
      <SegmentedControlItem value="regex" className="max-md:px-1.5">
        正则
      </SegmentedControlItem>
      {/* 路由类型只能在新建时选择。 */}
      {create && (
        <SegmentedControlItem value="group" className="max-md:px-1.5">
          合并路由
        </SegmentedControlItem>
      )}
    </SegmentedControl>
  );
  /** 同一个模型只有先建的那条会收到请求。 */
  const rival =
    create && !patterned && !grouped
      ? routes.find((route) => route.enabled && routeKind(route) === 'model' && route.modelId === draft.modelId)
      : undefined;
  const modelField = (
    <Field group label="模型" action={modeControl}>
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
            aria-label={typed.mode === 'regex' ? '正则表达式' : '通配符'}
            value={typed.mode === 'regex' ? typed.regex : glob}
            onChange={(e) => {
              const text = e.target.value;
              if (typed.mode === 'regex') {
                setTyped((prev) => ({ ...prev, regex: text }));
                patch({ modelId: `re:${text}` });
              } else setModelOrGlob(text);
            }}
            placeholder={typed.mode === 'regex' ? '^claude-sonnet-' : 'gpt-5*'}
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
            value={typed.exact}
            onValueChange={setModelOrGlob}
            placeholder="选择模型…"
            {...invalidProps('model')}
          />
          {issueText('model')}
          {rival && (
            <p role="status" className="text-xs leading-5 text-[var(--cb-warn)]">
              这个模型已经有路由，再建一条收不到请求
              <GuardedLink
                to={{ search: `?edit=${rival.id}` }}
                className="ml-2 font-medium whitespace-nowrap text-[var(--cb-text)] underline decoration-[var(--cb-line-2)] underline-offset-4 hover:decoration-current"
              >
                打开已有的路由
              </GuardedLink>
            </p>
          )}
        </div>
      )}
    </Field>
  );

  // 已有的精确路由很少改模型，放进高级设置；匹配规则本身就是这条路由的内容，始终显示。
  const modelInAdvanced = !create && !grouped && isExact(opened.route.modelId);
  const basis = preview.route.decision?.summary ?? [];
  const title = create ? '新建路由' : initial.name || initial.modelId;
  const accountOf = (channel: RouteChannel) => accounts.find(({ id }) => id === channel.accountId);
  const channelsNote = () => {
    if (preview.unavailable) return '没有可用的通道，请求会失败';
    if (shown.channels.length === 0) {
      if (manageChannels) return '没有通道时，请求会失败';
      if (!isExact(draft.modelId)) return '不选则自动加入匹配到的连接';
      return '没有可用的连接提供这个模型，请求会失败';
    }
    if (shown.channels.length === 1) return '只有一条通道，它不可用时请求会失败';
    if (draft.strategy === 'round_robin' || grouped) return '';
    // 有两条以上的通道在同一档里才有分界线。触屏上不能拖动通道。
    const divided = draft.strategy === 'weighted' &&
      buildChannelPriorityBuckets(shown.channels).some(({ channels }) => channels.length > 1);
    return (
      <>
        <span className="[@media(hover:none)]:hidden">
          {divided ? '拖分界线改占比，双击平分，拖通道改优先级' : '拖通道改优先级'}
        </span>
        <span className="hidden [@media(hover:none)]:inline">
          {divided ? '拖分界线改占比，优先级在菜单里改' : '优先级在菜单里改'}
        </span>
      </>
    );
  };
  const mode = modeOf(draft);
  const still = useReducedMotion();
  /** 新建时先选模型，选好了再说请求怎么分。 */
  const ready = !create || grouped || draft.modelId.replace(/^re:/, '').trim() !== '';

  return (
    <Editor
      title={title}
      translateTitle={create}
      avatar={!create && <RouteAvatar route={initial} size={36} />}
      description={!create && <RouteFacts route={opened.route} connById={connById} />}
      draft={changed}
      saving={saving}
      saveLabel={create ? '创建路由' : undefined}
      savingLabel={create ? '正在创建…' : undefined}
      error={error}
      onClose={onClose}
      onSave={() => void handleSave()}
    >
      {!modelInAdvanced && (create || !grouped) && modelField}

      {grouped && (
        <Field group label="合并哪些路由">
          <div id={`${fieldId}-sources`} className="grid gap-2">
            <SourceRoutes
              routes={routes.filter(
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

      <AnimatePresence initial={false}>
        {ready && (
          <motion.div
            initial={{ height: 0, marginBottom: 0, opacity: 0, overflow: 'clip' }}
            animate={{ height: 'auto', marginBottom: 24, opacity: 1, transitionEnd: { overflow: 'visible' } }}
            exit={{ height: 0, marginBottom: 0, opacity: 0, overflow: 'clip' }}
            transition={still ? { duration: 0 } : { duration: 0.4, ease: CORBEL_CALM }}
            className="space-y-6"
          >
            <div className="grid gap-2.5">
              <SegmentedControl
                value={mode}
                onValueChange={(next) => setMode(next as RouteMode)}
                size="sm"
                aria-label="调度方式"
                className="w-full"
              >
                {(Object.keys(ROUTE_MODES) as RouteMode[]).map((key) => (
                  <SegmentedControlItem key={key} value={key} className="px-1.5">
                    {ROUTE_MODES[key].label}
                  </SegmentedControlItem>
                ))}
              </SegmentedControl>
              <p className="cb-faint text-xs leading-5">{ROUTE_MODES[mode].desc}</p>
            </div>

            {/* 合并路由的通道在来源路由里维护，这里只展示。 */}
            {(!grouped || (!create && shown.channels.length > 0)) && (
              <div role="group" aria-label="通道" className="grid gap-2.5">
                {shown.channels.length > 0 && requestModel && (
                  <div className="mb-2 grid min-w-0 gap-2">
                    {patterned && matches.length > 1 && (
                      <Combobox
                        aria-label="按哪个模型计算占比"
                        start={<BrandAvatar model={requestModel} size={16} />}
                        options={matches.map((name) => ({
                          value: name,
                          label: name,
                          translate: false,
                          icon: <BrandAvatar model={name} size={16} />,
                        }))}
                        value={requestModel}
                        onValueChange={setTestModel}
                      />
                    )}
                    <Field inline label="模拟请求协议">
                      <Choice
                        short
                        label="模拟请求协议"
                        value={protocol ?? ''}
                        options={previewProtocolOptions}
                        onChange={(value) => setProtocol((value || undefined) as RouteDraftPreview['protocol'])}
                      />
                    </Field>
                  </div>
                )}
                <div id={`${fieldId}-channels`} data-guessing={preview.guessing || undefined}>
                  {shown.channels.length > 0 ? (
                    <RouteChannels
                      route={shown}
                      preview={preview}
                      locked={grouped}
                      action={
                        stopped.length > 1 && (
                          <Button size="xs" variant="ghost" className="-my-1.5 -mr-3" onClick={enableStopped}>
                            {`启用 ${stopped.length} 个已停用的连接`}
                          </Button>
                        )
                      }
                      connectionOf={connectionOf}
                      failureOf={(channel) => {
                        const account = accountOf(channel);
                        return account && connectionSwitches.failure(account);
                      }}
                      onChange={setChannels}
                      onEnableConnection={(channel) => {
                        const account = accountOf(channel);
                        if (account) track(connectionSwitches.set(account, true));
                      }}
                      tokensFor={tokensFor}
                      excludeActionFor={excludeActionFor}
                    />
                  ) : (
                    <span className="text-control font-semibold">通道</span>
                  )}
                </div>
                {!grouped && (
                  <div className="-mx-3 -mt-2 flex items-center gap-1">
                    {/* 和上面的通道同样的格子，加号排在灯的位置。 */}
                    <Combobox
                      aria-label="添加通道"
                      value=""
                      start={<Plus aria-hidden="true" className="cb-faint -mx-1 mr-0.5 size-3.5 shrink-0" />}
                      options={availableConns}
                      translateLabels={false}
                      onValueChange={(connId) => {
                        const connection = connById.get(connId);
                        if (connection) addConnections([connection]);
                      }}
                      placeholder="添加通道…"
                      emptyText="没有可添加的连接"
                      className="rounded-[14px] border-0 bg-transparent pr-3 pl-3 hover:bg-[var(--cb-surface-2)] focus-within:bg-[var(--cb-surface-2)] focus-within:ring-0 [&>button]:hidden"
                    />
                    {addable.length > 1 && (
                      <Button
                        size="xs"
                        variant="ghost"
                        aria-label={`添加全部 ${addable.length} 个可用的连接`}
                        onClick={() => addConnections(addable)}
                      >
                        {`全部 ${addable.length} 个`}
                      </Button>
                    )}
                  </div>
                )}
                {preview.error ? (
                  <RowFailure
                    failure={{ what: '没有算出占比', error: preview.error, retry: preview.retry }}
                    className="leading-relaxed"
                  />
                ) : (
                  <p
                    role="status"
                    className={cn(
                      'text-xs leading-5 empty:hidden',
                      preview.unavailable ? 'font-medium text-[var(--cb-down)]' : 'cb-faint',
                    )}
                  >
                    {channelsNote()}
                  </p>
                )}
              </div>
            )}
          </motion.div>
        )}
      </AnimatePresence>

      <FormSection
        title="高级设置"
        plain="对外名称、图标、模型映射"
        summary={[
          // 标题里已经写着的名字不再写一遍。
          !(create && grouped) && draft.name?.trim() && draft.name.trim() !== title && (
            <span translate="no">{draft.name.trim()}</span>
          ),
          modelInAdvanced && draft.modelId !== title && <span translate="no">{draft.modelId}</span>,
          draft.displayIcon && "指定了图标",
          draft.modelMapping?.trim() && "模型映射",
        ]}
      >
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
      {basis.length > 0 && (
        <FormSection title="选路依据">
          <ul className="cb-muted grid gap-1.5 text-xs leading-relaxed">
            {basis.map((line, index) => (
              <li key={index}>{line}</li>
            ))}
          </ul>
        </FormSection>
      )}
    </Editor>
  );
}

/** 这条路由到现在用得怎么样，写在名字下面。 */
function RouteFacts({
  route,
  connById,
}: {
  route: RouteItem;
  connById: ReadonlyMap<string, RouteConnection>;
}) {
  const records = route.channels.flatMap(({ connId }) => connById.get(connId)?.record ?? []);
  const sum = (pick: (record: (typeof records)[number]) => number) =>
    records.reduce((total, record) => total + pick(record), 0);
  const success = sum((record) => record.success);
  const total = success + sum((record) => record.failed);
  const cost = sum((record) => record.cost);
  if (total === 0) return <>还没有请求</>;
  return (
    <Facts>
      <span>{`${formatCompactNumber(total)} 次请求`}</span>
      <span>{`${Math.floor((success / total) * 1000) / 10}% 成功`}</span>
      {cost > 0 && <Money value={cost} />}
    </Facts>
  );
}
