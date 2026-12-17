import { createContext, useEffect, useMemo, useRef, useState, type ReactNode } from 'react';

/** Debounce before auto-detecting while the operator is still typing. */
const AUTO_DETECT_DEBOUNCE_MS = 700;

/**
 * Only probe once what was typed is host-like. `new URL('htt')` parses fine, so
 * existence of a hostname is not enough — require a dotted host (or localhost),
 * and accept the scheme-less form operators actually type (`nih.cc`).
 */
function looksLikeDetectableSiteUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed) return false;
  const candidate = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    return host === 'localhost' || /^[^./\s]+(\.[^./\s]+)+$/.test(host);
  } catch {
    return false;
  }
}
import { useLocation, useNavigate } from 'react-router-dom';
import {
  DndContext,
  KeyboardSensor,
  MouseSensor,
  TouchSensor,
  closestCenter,
  useDroppable,
  useSensor,
  useSensors,
  type DragEndEvent,
  type DragOverEvent,
  type DragStartEvent,
} from '@dnd-kit/core';
import {
  SortableContext,
  sortableKeyboardCoordinates,
  useSortable,
  verticalListSortingStrategy,
} from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { api } from '../api.js';
import CenteredModal from '../components/CenteredModal.js';
import ResponsiveFilterPanel from '../components/ResponsiveFilterPanel.js';
import { useToast } from '../components/Toast.js';
import ModernSelect from '../components/ModernSelect.js';
import { MobileCard, MobileField } from '../components/MobileCard.js';
import ResponsiveFormGrid from '../components/ResponsiveFormGrid.js';
import { useIsMobile } from '../components/useIsMobile.js';
import { pageForItemIndex } from '../components/clientPagination.js';
import PaginationControls from '../components/PaginationControls.js';
import { useClientPagination } from '../components/useClientPagination.js';
import { usePersistedPageSize } from '../components/usePersistedPageSize.js';
import DeleteConfirmModal from '../components/DeleteConfirmModal.js';
import SiteCreatedModal from '../components/SiteCreatedModal.js';
import { formatDateTimeLocal } from './helpers/checkinLogTime.js';
import { buildSiteFocusSearch, clearFocusParams, readFocusSiteId } from './helpers/navigationFocus.js';
import {SITE_PLATFORM_OPTIONS, SiteBalanceDisplay, SiteConnectionStats, SiteOutboundFlags, buildSiteConnectionSearchParams, getConfiguredSiteApiEndpoints, platformBadgeClass, resolveSiteCreatedSessionLabel} from './sites/sitePresentation.js';
import { tr } from '../i18n.js';
import { buildCustomDragReorderUpdates, buildCrossPageDropUpdates, buildUnpinMoveToFrontUpdates, canCrossPageDrop, sortItemsForDisplay, type SortMode } from './helpers/listSorting.js';
import { resolveInitialConnectionSegment } from './helpers/defaultConnectionSegment.js';
import {
  applyBrowserUaMode,
  buildSiteSaveAction,
  emptySiteApiEndpoint,
  emptySiteCustomHeader,
  emptySiteForm,
  isBrowserUaModeEnabled,
  serializeSiteApiEndpoints,
  serializeSiteCustomHeaders,
  siteFormFromSite,
  type SiteEditorState,
  type SiteApiEndpointField,
  type SiteForm,
} from './helpers/sitesEditor.js';
import {
  detectSiteInitializationPreset,
  getSiteInitializationPreset,
} from '../../shared/siteInitializationPresets.js';
import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';
import { StatusPill } from '../components/StatusText.js';

type SiteSubscriptionSummary = {
  activeCount: number;
  totalUsedUsd: number;
  totalMonthlyLimitUsd?: number | null;
  totalRemainingUsd?: number | null;
  nextExpiresAt?: string | null;
  planNames?: string[];
  updatedAt?: number | null;
};

type SiteRow = {
  id: number;
  name: string;
  url: string;
  platform?: string;
  status?: string;
  proxyUrl?: string | null;
  customHeaders?: string | null;
  customHeadersOverrideRequestHeaders?: boolean | null;
  unredacted?: boolean | null;
  globalWeight?: number;
  isPinned?: boolean;
  sortOrder?: number;
  totalBalance?: number;
  totalBalanceUsed?: number;
  todayReward?: number;
  todaySpend?: number;
  subscriptionSummary?: SiteSubscriptionSummary | null;
  healthState?: {
    state: 'healthy' | 'unhealthy' | 'degraded' | 'unknown' | 'disabled';
    reason: string;
    source: string;
    checkedAt: string | null;
  };
  connectionStats?: {
    accounts: number;
    sessions: number;
    apiKeys: number;
    tokens: number;
  } | null;
  disabledModels?: {
    total: number;
    keys: Array<{ accountId: number; username: string | null; count: number }>;
  } | null;
  createdAt?: string;
  apiEndpoints?: Array<{
    id?: number;
    url: string;
    enabled?: boolean;
    sortOrder?: number;
    cooldownUntil?: string | null;
    lastFailureReason?: string | null;
  }>;
};

type SiteDropPosition = 'before' | 'after' | null;

/**
 * A cross-page drop target: the band at the top/bottom edge of the list, shown
 * only while a drag is in flight. Dropping on it moves the dragged row to the
 * far edge of the adjacent page — that is how a row leaves the current page,
 * since a page only ever contains its own rows.
 */
function SitePageDropBand({
  direction,
  active,
  label,
}: {
  direction: 'prev' | 'next';
  active: boolean;
  label: string;
}) {
  const { setNodeRef, isOver } = useDroppable({ id: `page-band-${direction}`, disabled: !active });
  if (!active) return null;
  return (
    <div
      ref={setNodeRef}
      className={`site-page-drop-band site-page-drop-band-${direction} ${isOver ? 'is-over' : ''}`}
      data-testid={`site-page-band-${direction}`}
    >
      <span className="site-page-drop-band-label">{label}</span>
    </div>
  );
}

/**
 * The whole row/card is the drag surface — there is no handle button.
 * `setActivatorNodeRef`/`attributes`/`listeners` therefore land on the row
 * itself; the sensor constraints below are what keep that from fighting the
 * row's own buttons and the mobile scroll.
 */
type SiteSortable = ReturnType<typeof useSortable>;

function SortableSiteTableRow({
  id,
  label,
  disabled,
  dropPosition,
  className,
  rowRef,
  children,
}: {
  id: number;
  label?: string | null;
  disabled: boolean;
  dropPosition: SiteDropPosition;
  className: string;
  rowRef: (node: HTMLTableRowElement | null) => void;
  children: ReactNode;
}) {
  const sortable = useSortable({ id, disabled });
  const translatedTransform = sortable.transform
    ? { ...sortable.transform, scaleX: 1, scaleY: 1 }
    : null;

  return (
    <SiteSortableContext.Provider value={sortable}>
      <tr
        ref={(node) => {
          sortable.setNodeRef(node);
          rowRef(node);
        }}
        // NOT `{...sortable.attributes}`: that carries role="button", which
        // would turn the <tr> into a button and destroy the table semantics for
        // screen readers. Keyboard dragging only needs the listeners plus a
        // focusable element, so those are set explicitly.
        {...sortable.listeners}
        tabIndex={disabled ? undefined : 0}
        aria-roledescription={disabled ? undefined : tr('可拖拽排序的站点行')}
        aria-describedby={sortable.attributes['aria-describedby']}
        aria-label={disabled || !label ? undefined : `拖拽调整「${label}」的顺序`}
        data-testid={`site-row-${id}`}
        className={`${className} ${sortable.isDragging ? 'site-sort-dragging' : ''} ${dropPosition ? `site-sort-drop-${dropPosition}` : ''} ${!disabled ? 'site-row-draggable' : ''}`.trim()}
        style={{
          // The row itself travels with the pointer at its own size — no copy,
          // no scaling. Neighbours are shifted by the sorting strategy, and the
          // moving row must not carry a transition or it lags behind the cursor.
          transform: CSS.Translate.toString(translatedTransform),
          transition: sortable.isDragging ? undefined : (sortable.transition || undefined),
          position: 'relative',
          zIndex: sortable.isDragging ? 3 : undefined,
        }}
      >
        {children}
      </tr>
    </SiteSortableContext.Provider>
  );
}

/**
 * Exposes the sortable state to descendants (e.g. the drop indicator) without
 * threading it through props.
 */
const SiteSortableContext = createContext<SiteSortable | null>(null);

function SortableSiteMobileItem({
  id,
  label,
  disabled,
  dropPosition,
  children,
}: {
  id: number;
  label?: string | null;
  disabled: boolean;
  dropPosition: SiteDropPosition;
  children: ReactNode;
}) {
  const sortable = useSortable({ id, disabled });
  return (
    <SiteSortableContext.Provider value={sortable}>
      <div
        ref={sortable.setNodeRef}
        {...sortable.listeners}
        // Same reasoning as the table row: no role="button" on a container that
        // already holds buttons and links inside it.
        tabIndex={disabled ? undefined : 0}
        aria-roledescription={disabled ? undefined : tr('可拖拽排序的站点卡片')}
        aria-describedby={sortable.attributes['aria-describedby']}
        aria-label={disabled || !label ? undefined : `拖拽调整「${label}」的顺序`}
        className={`${sortable.isDragging ? 'site-sort-dragging' : ''} ${dropPosition ? `site-sort-drop-${dropPosition}` : ''} ${!disabled ? 'site-card-draggable' : ''}`.trim()}
        style={{
          transform: CSS.Translate.toString(sortable.transform),
          transition: sortable.isDragging ? undefined : (sortable.transition || undefined),
          position: 'relative',
          zIndex: sortable.isDragging ? 3 : undefined,
        }}
      >
        {children}
      </div>
    </SiteSortableContext.Provider>
  );
}

export default function Sites() {
  const location = useLocation();
  const navigate = useNavigate();
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [sortMode, setSortMode] = useState<SortMode>('custom');
  const [highlightSiteId, setHighlightSiteId] = useState<number | null>(null);
  const [editor, setEditor] = useState<SiteEditorState | null>(null);
  const apiEndpointDraftIdRef = useRef(0);
  const createApiEndpointDraftId = () => {
    apiEndpointDraftIdRef.current += 1;
    return `site-api-endpoint-draft-${apiEndpointDraftIdRef.current}`;
  };
  const createEmptyApiEndpointRow = (): SiteApiEndpointField => ({
    ...emptySiteApiEndpoint(),
    draftId: createApiEndpointDraftId(),
  });
  const hydrateSiteForm = (value: SiteForm): SiteForm => {
    const sourceRows = value.apiEndpoints.length > 0 ? value.apiEndpoints : [createEmptyApiEndpointRow()];
    return {
      ...value,
      apiEndpoints: sourceRows.map((endpoint) => ({
        ...endpoint,
        draftId: endpoint.draftId || createApiEndpointDraftId(),
      })),
    };
  };
  const createEmptySiteForm = (): SiteForm => hydrateSiteForm(emptySiteForm());
  const [form, setForm] = useState<SiteForm>(() => createEmptySiteForm());
  const [detecting, setDetecting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [togglingSiteId, setTogglingSiteId] = useState<number | null>(null);
  const [orderingSiteId, setOrderingSiteId] = useState<number | null>(null);
  const [activeDragSiteId, setActiveDragSiteId] = useState<number | null>(null);
  const [overDragSiteId, setOverDragSiteId] = useState<number | null>(null);
  const [pinningSiteId, setPinningSiteId] = useState<number | null>(null);
  const [expandedSiteIds, setExpandedSiteIds] = useState<number[]>([]);
  const [createdSiteForChoice, setCreatedSiteForChoice] = useState<{
    id: number;
    name: string;
    platform?: string | null;
    initializationPresetId?: string | null;
  } | null>(null);
  const [selectedInitializationPresetId, setSelectedInitializationPresetId] = useState<string | null>(null);
  const isMobile = useIsMobile();
  const [showMobileTools, setShowMobileTools] = useState(false);
  const [deleteConfirm, setDeleteConfirm] = useState<null | {
    mode: 'single';
    siteId?: number;
    siteName?: string;
  }>(null);
  const lastEditorRef = useRef<SiteEditorState | null>(null);
  const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map());
  const sitesTableWrapRef = useRef<HTMLDivElement | null>(null);
  const highlightTimerRef = useRef<number | null>(null);
  const autoDetectTimerRef = useRef<number | null>(null);
  const toast = useToast();
  // The whole row is the drag surface, so the sensors must not steal gestures
  // the row already needs:
  //  - mouse: a 6px move before a drag starts, so clicking 详情/编辑/禁用 still
  //    lands as a click and only a real drag lifts the row;
  //  - touch: a 180ms hold, so a swipe scrolls the list instead of dragging.
  const siteSortSensors = useSensors(
    useSensor(MouseSensor, { activationConstraint: { distance: 6 } }),
    useSensor(TouchSensor, { activationConstraint: { delay: 180, tolerance: 8 } }),
    useSensor(KeyboardSensor, { coordinateGetter: sortableKeyboardCoordinates }),
  );
  const selectedInitializationPreset = useMemo(
    () => getSiteInitializationPreset(selectedInitializationPresetId),
    [selectedInitializationPresetId],
  );
  const primarySiteUrlAnalysis = useMemo(() => analyzePrimarySiteUrl(form.url), [form.url]);
  // API 地址池空框的幽灵提示：主站已填时显示「留空则跟随主站：<主站>」，
  // 让「不填=跟随主站」的后果直接出现在决策点上（保存语义不变：空行不存，运行时回退）。
  const apiEndpointGhostPlaceholder = useMemo(() => {
    const primary = String(form.url ?? '').trim();
    return primary ? `留空则跟随主站：${primary}` : tr('API 请求地址（如 https://api.nih.cc）');
  }, [form.url]);
  const latestPrimarySiteUrlRef = useRef(form.url);
  const latestProxyUrlRef = useRef(form.proxyUrl);
  const latestPlatformRef = useRef(form.platform);
  // Platform that came from detection (as opposed to a manual pick): it may be
  // overwritten by a later detection, a hand-picked one may not.
  const autoDetectedPlatformRef = useRef<string | null>(null);
  const autoDetectSignatureRef = useRef<string | null>(null);
  const handleDetectRef = useRef<(options?: { silent?: boolean }) => Promise<void>>(async () => {});
  const latestInitializationPresetIdRef = useRef(selectedInitializationPresetId);

  useEffect(() => {
    latestPrimarySiteUrlRef.current = form.url;
  }, [form.url]);

  useEffect(() => {
    latestProxyUrlRef.current = form.proxyUrl;
  }, [form.proxyUrl]);

  useEffect(() => {
    latestPlatformRef.current = form.platform;
  }, [form.platform]);

  useEffect(() => {
    latestInitializationPresetIdRef.current = selectedInitializationPresetId;
  }, [selectedInitializationPresetId]);

  if (editor) lastEditorRef.current = editor;
  const activeEditor = editor || lastEditorRef.current;
  const isEditing = activeEditor?.mode === 'edit';
  const isAdding = editor?.mode === 'add';
  const formInputStyle = {
    width: '100%',
    padding: '10px 14px',
    border: '1px solid var(--color-border)',
    borderRadius: 'var(--radius-sm)',
    fontSize: 13,
    outline: 'none',
    background: 'var(--color-bg-inset)',
    color: 'var(--color-text-primary)',
  } as const;

  const load = async () => {
    try {
      const rows = await api.getSites();
      setSites(rows || []);
    } catch {
      toast.error(tr('加载站点列表失败'));
    } finally {
      setLoaded(true);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const sortedSites = useMemo(
    () => sortItemsForDisplay(sites, sortMode, (site) => site.totalBalance || 0),
    [sites, sortMode],
  );
  const [exactPageSize, setExactPageSize] = usePersistedPageSize('sites');
  const effectivePageSize = exactPageSize;
  // resetKey = 排序模式 only：切换排序才回到第 1 页；列表在挂载/刷新后从空填充
  // 时（0→N）绝不能重置 —— 那会和 URL 的 ?page=N 恢复互相拉扯，先画一帧第 1 页
  // 再跳回来（移动端可见的「页面来回闪烁」）。越界页码由 resolveClientPagination
  // 收敛，列表缩短无需重置。
  const {
    page: safePage,
    setPage,
    totalPages,
    pageSize,
    pagedItems: pagedSites,
    showControls: showSitePagination,
  } = useClientPagination(sortedSites, sortMode, effectivePageSize);
  const activeDragIndex = activeDragSiteId == null
    ? -1
    : pagedSites.findIndex((site) => site.id === activeDragSiteId);
  const overDragIndex = overDragSiteId == null
    ? -1
    : pagedSites.findIndex((site) => site.id === overDragSiteId);

  const getSiteDropPosition = (siteId: number): SiteDropPosition => {
    if (activeDragIndex < 0 || overDragIndex < 0 || siteId !== overDragSiteId || siteId === activeDragSiteId) {
      return null;
    }
    const activeSite = pagedSites[activeDragIndex];
    const overSite = pagedSites[overDragIndex];
    if (
      !activeSite
      || !overSite
      || !!activeSite.isPinned !== !!overSite.isPinned
      || (activeSite.status === 'disabled') !== (overSite.status === 'disabled')
    ) {
      return null;
    }
    return activeDragIndex < overDragIndex ? 'after' : 'before';
  };

  // 页码持久化到 URL（?page=N），跳详情页返回后仍停留在原页。
  // 只在 URL 本身变化（前进/后退/外链进入）时把 URL 页同步回 state；不能把
  // safePage 放进依赖里 —— 点击翻页时 setPage(next) 是紧急更新（先画新页），
  // navigate 是低优先级 transition（URL 后提交），中间那一帧会把「新状态 vs
  // 旧 URL」误判为不一致而把页码拽回旧页，移动端就能看到 3→2→3 的来回闪。
  // 用 ref 读最新 safePage 做比较，effect 只随 location.search 触发。
  const safePageRef = useRef(safePage);
  useEffect(() => {
    safePageRef.current = safePage;
  });
  useEffect(() => {
    const urlPage = Number.parseInt(new URLSearchParams(location.search).get('page') || '', 10);
    if (Number.isFinite(urlPage) && urlPage >= 1 && urlPage !== safePageRef.current) {
      setPage(urlPage);
    }
  }, [location.search, setPage]);

  const normalizedFormPlatform = String(form.platform ?? '').trim();

  // Auto-detect once the URL (or the proxy) settles, instead of only when the
  // field loses focus — typing a URL and going straight to Save skipped
  // detection entirely. The proxy is part of the trigger because a site that is
  // only reachable through a proxy cannot be detected without it: filling the
  // proxy in has to re-run the probe.
  useEffect(() => {
    if (!editor) return;
    const url = String(form.url ?? '').trim();
    const platformPinned = Boolean(normalizedFormPlatform)
      && normalizedFormPlatform !== autoDetectedPlatformRef.current;
    if (!url || platformPinned || !looksLikeDetectableSiteUrl(url)) return;
    if (autoDetectSignatureRef.current === `${url}\n${String(form.proxyUrl ?? '').trim()}`) return;

    const timer = window.setTimeout(() => {
      autoDetectTimerRef.current = null;
      void handleDetectRef.current({ silent: true });
    }, AUTO_DETECT_DEBOUNCE_MS);
    autoDetectTimerRef.current = timer;
    return () => {
      window.clearTimeout(timer);
      if (autoDetectTimerRef.current === timer) autoDetectTimerRef.current = null;
    };
    // handleDetect is reached through a ref: depending on it directly would
    // restart the timer on every re-render it causes.
  }, [editor, form.url, form.proxyUrl, normalizedFormPlatform]);
  const platformOptions = useMemo(() => {
    const current = normalizedFormPlatform;
    const options = SITE_PLATFORM_OPTIONS
      .map((option) => option.value === 'claude'
        ? { ...option, label: 'claude API', description: tr('Claude / Anthropic 接口，手填 Base URL + API Key') }
        : option);
    return (!current || options.some((option) => option.value === current))
      ? options
      : [
        ...options,
        { value: current, label: `${current}（当前值）` },
      ];
  }, [normalizedFormPlatform]);
  const selectedOauthProvider = null;
  const platformSelectValue = form.platform;

  useEffect(() => {
    return () => {
      if (highlightTimerRef.current) {
        window.clearTimeout(highlightTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    const focusSiteId = readFocusSiteId(location.search);
    if (!focusSiteId || !loaded) return;

    const cleanedSearch = clearFocusParams(location.search);
    const targetIndex = sortedSites.findIndex((site) => site.id === focusSiteId);
    if (targetIndex < 0) {
      navigate({ pathname: location.pathname, search: cleanedSearch }, { replace: true });
      return;
    }
    const targetPage = pageForItemIndex(targetIndex, pageSize);
    if (targetPage !== safePage) {
      setPage(targetPage);
      return;
    }

    const row = rowRefs.current.get(focusSiteId);
    if (!row) {
      return;
    }

    row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setHighlightSiteId(focusSiteId);
    if (highlightTimerRef.current) window.clearTimeout(highlightTimerRef.current);
    highlightTimerRef.current = window.setTimeout(() => {
      setHighlightSiteId((current) => (current === focusSiteId ? null : current));
    }, 2200);

    navigate({ pathname: location.pathname, search: cleanedSearch }, { replace: true });
  }, [loaded, location.pathname, location.search, navigate, pageSize, safePage, sortedSites]);

  const closeEditor = () => {
    setEditor(null);
    setForm(createEmptySiteForm());
    setSelectedInitializationPresetId(null);
  };

  const scrollToEditorTop = () => {
    const scrollTo = (globalThis as { scrollTo?: (options?: ScrollToOptions) => void }).scrollTo;
    if (typeof scrollTo === 'function') {
      scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const openAdd = () => {
    if (isAdding) {
      closeEditor();
      return;
    }
    setEditor({ mode: 'add' });
    setForm(createEmptySiteForm());
    setSelectedInitializationPresetId(null);
    scrollToEditorTop();
  };

  const openEdit = (site: SiteRow) => {
    setEditor({ mode: 'edit', editingSiteId: site.id });
    setForm(hydrateSiteForm(siteFormFromSite(site)));
    setSelectedInitializationPresetId(detectSiteInitializationPreset(site.url, site.platform)?.id || null);
    scrollToEditorTop();
  };

  const handleSave = async () => {
    if (!editor) return;
    const parsedGlobalWeight = Number(form.globalWeight);
    if (!Number.isFinite(parsedGlobalWeight) || parsedGlobalWeight <= 0) {
      toast.error(tr('全局权重必须是大于 0 的数字'));
      return;
    }
    const serializedCustomHeaders = serializeSiteCustomHeaders(form.customHeaders);
    if (!serializedCustomHeaders.valid) {
      toast.error(serializedCustomHeaders.error || tr('自定义请求头格式不正确'));
      return;
    }
    const serializedApiEndpoints = serializeSiteApiEndpoints(form.apiEndpoints);
    if (!serializedApiEndpoints.valid) {
      toast.error(serializedApiEndpoints.error || tr('API 请求地址格式不正确'));
      return;
    }

    const payload = {
      name: String(form.name ?? '').trim(),
      url: primarySiteUrlAnalysis.persistedUrl || String(form.url ?? '').trim(),
      platform: normalizedFormPlatform,
      initializationPresetId: selectedInitializationPresetId,
      proxyUrl: String(form.proxyUrl ?? '').trim(),
      apiEndpoints: selectedOauthProvider ? [] : serializedApiEndpoints.apiEndpoints,
      customHeaders: selectedOauthProvider ? '' : serializedCustomHeaders.customHeaders,
      customHeadersOverrideRequestHeaders: selectedOauthProvider ? false : !!form.customHeadersOverrideRequestHeaders,
      unredacted: selectedOauthProvider ? false : !!form.unredacted,
      paramOverride: selectedOauthProvider ? null : (String(form.paramOverride ?? '').trim() || null),
      globalWeight: Number(parsedGlobalWeight.toFixed(3)),
      protocolProfile: selectedOauthProvider
        ? JSON.stringify({ preferResponses: false, preferMessages: false, requireCodexClient: false, credentialMode: 'auto' })
        : JSON.stringify(form.protocolProfile),
    };
    if (!payload.name || !payload.url) {
      toast.error(tr('请填写站点名称和 URL'));
      return;
    }
    if (editor.mode === 'add' && !payload.platform) {
      toast.error(tr('无法自动识别站点类型，请手动选择站点类型后再保存'));
      return;
    }

    setSaving(true);
    try {
      const action = buildSiteSaveAction(editor, payload);
      if (action.kind === 'add') {
        const created = await api.addSite(action.payload);
        toast.success(`站点 "${payload.name}" 已添加`);
        const createdUrl = typeof created?.url === 'string' ? created.url.trim() : '';
        if (
          primarySiteUrlAnalysis.action === 'auto_strip_known_api_suffix'
          && createdUrl
        ) {
          toast.info(`已自动规范化主站点 URL 为 ${createdUrl}`);
        }
        const createdSiteId = Number(created?.id) || 0;
        if (createdSiteId > 0) {
          const createdPlatform = typeof created?.platform === 'string' && created.platform.trim()
            ? created.platform.trim()
            : payload.platform;
          const returnedPreset = getSiteInitializationPreset(created?.initializationPresetId);
          const fallbackPreset = selectedInitializationPreset && selectedInitializationPreset.platform === createdPlatform
            ? selectedInitializationPreset
            : null;
          setCreatedSiteForChoice({
            id: createdSiteId,
            name: payload.name,
            platform: createdPlatform,
            initializationPresetId: returnedPreset?.id || fallbackPreset?.id || null,
          });
        }
      } else {
        const updated = await api.updateSite(action.id, action.payload);
        toast.success(`站点 "${payload.name}" 已更新`);
        const updatedUrl = typeof updated?.url === 'string' ? updated.url.trim() : '';
        if (
          primarySiteUrlAnalysis.action === 'auto_strip_known_api_suffix'
          && updatedUrl
        ) {
          toast.info(`已自动规范化主站点 URL 为 ${updatedUrl}`);
        }
      }
      closeEditor();
      await load();
    } catch (e) {
      const eMessage = e instanceof Error ? e.message : String(e);
      toast.error(eMessage || tr('保存失败'));
    } finally {
      setSaving(false);
    }
  };

  const updateCustomHeaderRow = (index: number, field: 'key' | 'value', value: string) => {
    setForm((prev) => ({
      ...prev,
      customHeaders: prev.customHeaders.map((item, itemIndex) => (
        itemIndex === index
          ? { ...item, [field]: value }
          : item
      )),
    }));
  };

  const addCustomHeaderRow = () => {
    setForm((prev) => ({
      ...prev,
      customHeaders: [...prev.customHeaders, emptySiteCustomHeader()],
    }));
  };

  const removeCustomHeaderRow = (index: number) => {
    setForm((prev) => {
      const nextHeaders = prev.customHeaders.filter((_, itemIndex) => itemIndex !== index);
      return {
        ...prev,
        customHeaders: nextHeaders.length > 0 ? nextHeaders : [emptySiteCustomHeader()],
      };
    });
  };

  const updateApiEndpointRow = (index: number, patch: Partial<SiteApiEndpointField>) => {
    setForm((prev) => ({
      ...prev,
      apiEndpoints: prev.apiEndpoints.map((item, itemIndex) => (
        itemIndex === index
          ? { ...item, ...patch }
          : item
      )),
    }));
  };

  const addApiEndpointRow = () => {
    setForm((prev) => ({
      ...prev,
      apiEndpoints: [...prev.apiEndpoints, createEmptyApiEndpointRow()],
    }));
  };

  const removeApiEndpointRow = (index: number) => {
    setForm((prev) => {
      const nextEndpoints = prev.apiEndpoints.filter((_, itemIndex) => itemIndex !== index);
      return {
        ...prev,
        apiEndpoints: nextEndpoints.length > 0 ? nextEndpoints : [createEmptyApiEndpointRow()],
      };
    });
  };

  const moveApiEndpointRow = (index: number, direction: 'up' | 'down') => {
    setForm((prev) => {
      const targetIndex = direction === 'up' ? index - 1 : index + 1;
      if (targetIndex < 0 || targetIndex >= prev.apiEndpoints.length) return prev;
      const nextEndpoints = [...prev.apiEndpoints];
      const [current] = nextEndpoints.splice(index, 1);
      nextEndpoints.splice(targetIndex, 0, current);
      return {
        ...prev,
        apiEndpoints: nextEndpoints,
      };
    });
  };

  /**
   * 从站点页进入账号/API Key 连接创建流程。
   */
  const openSiteConnectionFlow = (input: {
    siteId: number;
    platform?: string | null;
    initializationPresetId?: string | null;
    choice: 'session' | 'apikey' | 'later';
  }) => {
    const params = buildSiteConnectionSearchParams({
      siteId: input.siteId,
      initializationPresetId: input.initializationPresetId,
    });

    if (input.choice === 'session') {
      navigate(`/sites/${input.siteId}?${params.toString()}`, { state: { fromSearch: location.search } });
      return;
    }

    params.set('segment', 'apikey');
    navigate(`/sites/${input.siteId}?${params.toString()}`, { state: { fromSearch: location.search } });
  };

  const handleSiteCreatedChoice = (choice: 'session' | 'apikey' | 'later') => {
    if (!createdSiteForChoice) return;

    if (choice === 'session' || choice === 'apikey') {
      openSiteConnectionFlow({
        siteId: createdSiteForChoice.id,
        platform: createdSiteForChoice.platform,
        initializationPresetId: createdSiteForChoice.initializationPresetId,
        choice,
      });
    }
    // choice === 'later': 不跳转，留在当前页面

    setCreatedSiteForChoice(null);
    closeEditor();
    load();
  };

  const handleDetect = async (options?: { silent?: boolean }) => {
    const requestedUrl = String(form.url ?? '').trim();
    const requestedProxyUrl = String(form.proxyUrl ?? '').trim();
    const requestedPlatform = normalizedFormPlatform;
    const requestedInitializationPresetId = selectedInitializationPresetId;
    const requestedSignature = `${requestedUrl}\n${requestedProxyUrl}`;
    if (!requestedUrl) {
      if (!options?.silent) toast.error(tr('请先输入 URL'));
      return;
    }
    const requestedPrimarySiteUrl = analyzePrimarySiteUrl(requestedUrl);
    setDetecting(true);
    try {
      const result = requestedProxyUrl
        ? await api.detectSite(requestedUrl, requestedProxyUrl)
        : await api.detectSite(requestedUrl);
      if (
        String(latestPrimarySiteUrlRef.current ?? '').trim() !== requestedUrl
        || String(latestProxyUrlRef.current ?? '').trim() !== requestedProxyUrl
        || String(latestPlatformRef.current ?? '').trim() !== requestedPlatform
        || latestInitializationPresetIdRef.current !== requestedInitializationPresetId
      ) {
        return;
      }
      if (result?.platform) {
        autoDetectedPlatformRef.current = result.platform;
        autoDetectSignatureRef.current = requestedSignature;
        const detectedPreset = getSiteInitializationPreset(result?.initializationPresetId);
        setForm((prev) => ({
          ...prev,
          platform: result.platform,
          url: requestedPrimarySiteUrl.action === 'auto_strip_known_api_suffix'
            && typeof result?.url === 'string'
            && String(result.url).trim()
            ? String(result.url).trim()
            : prev.url,
        }));
        setSelectedInitializationPresetId((current) => {
          if (detectedPreset) return detectedPreset.id;
          const activePreset = getSiteInitializationPreset(current);
          if (activePreset && activePreset.platform !== result.platform) return null;
          return current;
        });
        if (
          requestedPrimarySiteUrl.action === 'auto_strip_known_api_suffix'
          && typeof result?.url === 'string'
            && String(result.url).trim()
        ) {
          toast.info(`已自动规范化主站点 URL 为 ${String(result.url).trim()}`);
        }
        toast.success(
          detectedPreset
            ? `检测到平台: ${result.platform}（${detectedPreset.label}）`
            : `检测到平台: ${result.platform}`,
        );
      } else {
        // Leave the signature unset so a later edit (e.g. filling in the proxy
        // the site needs) retries the probe instead of being skipped.
        if (autoDetectSignatureRef.current === requestedSignature) {
          autoDetectSignatureRef.current = null;
        }
        if (!options?.silent) toast.error(result?.error || tr('无法识别平台类型'));
      }
    } catch (e) {
      if (autoDetectSignatureRef.current === requestedSignature) {
        autoDetectSignatureRef.current = null;
      }
      const eMessage = e instanceof Error ? e.message : String(e);
      if (!options?.silent) toast.error(eMessage || tr('自动检测失败'));
    } finally {
      setDetecting(false);
    }
  };

  useEffect(() => {
    handleDetectRef.current = handleDetect;
  });

  useEffect(() => () => {
    if (autoDetectTimerRef.current !== null) {
      window.clearTimeout(autoDetectTimerRef.current);
      autoDetectTimerRef.current = null;
    }
  }, []);

  const handleDelete = async (site: SiteRow) => {
    setDeleteConfirm({ mode: 'single', siteId: site.id, siteName: site.name });
  };

  const handleToggleStatus = async (site: SiteRow) => {
    const nextStatus = site.status === 'disabled' ? 'active' : 'disabled';
    setTogglingSiteId(site.id);
    try {
      await api.updateSite(site.id, { status: nextStatus });
      toast.success(nextStatus === 'disabled' ? `${tr('站点')} "${site.name}" ${tr('已禁用')}` : `${tr('站点')} "${site.name}" ${tr('已启用')}`);
      await load();
    } catch (e) {
      const eMessage = e instanceof Error ? e.message : String(e);
      toast.error(eMessage || tr('切换站点状态失败'));
    } finally {
      setTogglingSiteId(null);
    }
  };

  /**
   * 从站点列表直接进入 API Key 批量添加入口。
   */
  const handleOpenSiteApiKey = (site: SiteRow) => {
    openSiteConnectionFlow({
      siteId: site.id,
      platform: site.platform,
      initializationPresetId: detectSiteInitializationPreset(site.url, site.platform)?.id || null,
      choice: 'apikey',
    });
  };

  const handleTogglePin = async (site: SiteRow) => {
    const nextPinned = !site.isPinned;
    setPinningSiteId(site.id);
    try {
      if (nextPinned) {
        // 置顶：只改 isPinned，sortOrder 保留（排在最前）
        await api.updateSite(site.id, { isPinned: true });
      } else {
        // 取消置顶：放在非置顶组最前（sortOrder=0），其他非置顶下移
        const unpinUpdates = buildUnpinMoveToFrontUpdates(sites, site.id);
        await Promise.all([
          api.updateSite(site.id, { isPinned: false, sortOrder: 0 }),
          ...unpinUpdates.map((update) => api.updateSite(update.id, { sortOrder: update.sortOrder })),
        ]);
      }
      toast.success(nextPinned ? `${tr('站点')} "${site.name}" ${tr('已置顶')}` : `${tr('站点')} "${site.name}" ${tr('已取消置顶')}`);
      await load();
    } catch (e) {
      const eMessage = e instanceof Error ? e.message : String(e);
      toast.error(eMessage || tr('切换置顶失败'));
    } finally {
      setPinningSiteId(null);
    }
  };

  const clearSiteDragState = () => {
    setActiveDragSiteId(null);
    setOverDragSiteId(null);
    if (typeof document !== 'undefined') document.body.classList.remove('site-drag-active');
  };

  /**
   * Persist a computed reorder: paint it optimistically, write every changed
   * sortOrder, then reload. Shared by the in-page drop and the cross-page band
   * drop so both behave identically on failure.
   */
  const applySiteOrderUpdates = async (
    activeId: number,
    updates: Array<{ id: number; sortOrder: number }>,
  ) => {
    const orderById = new Map(updates.map((update) => [update.id, update.sortOrder]));
    setOrderingSiteId(activeId);
    setSites((current) => current.map((site) => (
      orderById.has(site.id) ? { ...site, sortOrder: orderById.get(site.id) } : site
    )));
    try {
      await Promise.all(updates.map((update) => api.updateSite(update.id, { sortOrder: update.sortOrder })));
      await load();
    } catch (e) {
      const eMessage = e instanceof Error ? e.message : String(e);
      toast.error(eMessage || tr('更新排序失败'));
      await load();
    } finally {
      setOrderingSiteId(null);
    }
  };

  const crossPageDrop = useMemo(
    () => canCrossPageDrop(sortedSites, activeDragSiteId, pageSize, safePage),
    [sortedSites, activeDragSiteId, pageSize, safePage],
  );
  const canDropToPrevPage = crossPageDrop.prev;
  const canDropToNextPage = crossPageDrop.next;
  /**
   * The page's own rows. The cross-page bands are plain droppables, so they are
   * registered with the DndContext on their own and must stay out of here —
   * they are not sortable items and would perturb the sorting strategy.
   */
  const sortableContextItems = useMemo(
    () => pagedSites.map((site) => site.id),
    [pagedSites],
  );

  const handleSiteDragStart = (event: DragStartEvent) => {
    const siteId = Number(event.active.id);
    setActiveDragSiteId(Number.isFinite(siteId) ? siteId : null);
    setOverDragSiteId(Number.isFinite(siteId) ? siteId : null);
    // Whole-row drag: keep the grabbing cursor wherever the pointer travels,
    // not just over the floating copy.
    if (typeof document !== 'undefined') document.body.classList.add('site-drag-active');
  };

  const handleSiteDragOver = (event: DragOverEvent) => {
    const overRaw = event.over ? String(event.over.id) : null;
    if (overRaw === 'page-band-prev' || overRaw === 'page-band-next') {
      // A page band is not a row: keep the drop indicator off the rows.
      setOverDragSiteId(null);
      return;
    }
    const siteId = overRaw == null ? null : Number(overRaw);
    setOverDragSiteId(siteId != null && Number.isFinite(siteId) ? siteId : null);
  };

  const handleSiteDragEnd = async (event: DragEndEvent) => {
    const activeId = Number(event.active.id);
    const overRaw = event.over ? String(event.over.id) : null;
    const pageBand = overRaw === 'page-band-prev' || overRaw === 'page-band-next'
      ? (overRaw === 'page-band-prev' ? 'prev' as const : 'next' as const)
      : null;
    const overId = pageBand ? null : (overRaw == null ? null : Number(overRaw));
    clearSiteDragState();
    if (!Number.isFinite(activeId)) return;

    if (pageBand) {
      const activeSite = sites.find((site) => site.id === activeId);
      if (!activeSite) return;
      const targetPage = pageBand === 'prev' ? safePage - 1 : safePage + 1;
      if (targetPage < 1 || targetPage > totalPages) return;
      const updates = buildCrossPageDropUpdates(sites, activeId, pageBand, pageSize, safePage);
      if (updates.length === 0) return;
      await applySiteOrderUpdates(activeId, updates);
      // Show where it landed: jump to the adjacent page (the URL carries the
      // page too, or the page-sync effect pulls the view back) and highlight the
      // moved row.
      setPage(targetPage);
      navigate(
        { pathname: location.pathname, search: buildSiteFocusSearch(location.search, activeId, targetPage) },
        { replace: true },
      );
      return;
    }

    if (overId == null || !Number.isFinite(overId) || activeId === overId) return;

    const activeSite = sites.find((site) => site.id === activeId);
    const overSite = sites.find((site) => site.id === overId);
    if (!activeSite || !overSite) return;
    if (
      !!activeSite.isPinned !== !!overSite.isPinned
      || (activeSite.status === 'disabled') !== (overSite.status === 'disabled')
    ) {
      toast.info(tr('置顶、普通和禁用站点需在各自分组内排序'));
      return;
    }

    const updates = buildCustomDragReorderUpdates(sites, activeId, overId);
    if (updates.length === 0) return;
    await applySiteOrderUpdates(activeId, updates);
  };

  const toggleSiteDetails = (siteId: number) => {
    setExpandedSiteIds((current) => (
      current.includes(siteId)
        ? current.filter((id) => id !== siteId)
        : [...current, siteId]
    ));
  };

  const confirmDelete = async () => {
    const target = deleteConfirm;
    if (!target?.siteId) return;

    setDeleteConfirm(null);
    setDeleting(target.siteId);
    try {
      await api.deleteSite(target.siteId);
      toast.success(`站点 "${target.siteName || target.siteId}" 已删除`);
      await load();
    } catch (e) {
      const eMessage = e instanceof Error ? e.message : String(e);
      toast.error(eMessage || tr('删除失败'));
    } finally {
      setDeleting(null);
    }
  };

  // 切换排序会把分页重置回第 1 页（useClientPagination 的 resetKey 变了）；
  // 清掉 URL 里残留的 ?page=N，与每页条数切换同一处理 —— 否则 URL 同步
  // effect 会用旧页码把我们刚重置的页码拽回旧页。
  const handleSortModeChange = (nextValue: string) => {
    setSortMode(nextValue as SortMode);
    const params = new URLSearchParams(location.search);
    if (params.get('page') !== null) {
      params.delete('page');
      navigate({ pathname: location.pathname, search: params.toString() }, { replace: true });
    }
  };

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h2 className="page-title">{tr('站点管理')}</h2>
        <div className="page-actions sites-page-actions">
          {isMobile ? (
            <>
              <button
                type="button"
                onClick={() => setShowMobileTools(true)}
                className="btn btn-ghost btn-outline"
              >{tr('排序与操作')}</button>
            </>
          ) : (
            <div className="sites-sort-select" style={{ minWidth: 156, position: 'relative', zIndex: 20 }}>
            <ModernSelect
            size="sm"
            value={sortMode}
            onChange={handleSortModeChange}
            options={[
            { value: 'custom', label: tr('默认排序') },
            { value: 'balance-desc', label: tr('余额高到低') },
            { value: 'balance-asc', label: tr('余额低到高') },
            ]}
            placeholder={tr('默认排序')}
            />
            </div>
          )}
          <button
            onClick={async () => {
              try {
                const res = await api.triggerCheckinAll();
                toast.success(res?.message || tr('已触发全部签到'));
              } catch (e) {
                const eMessage = e instanceof Error ? e.message : String(e);
                toast.error(eMessage || tr('签到触发失败'));
              }
            }}
            className="btn btn-soft-primary"
          >
            {tr('全部签到')}
          </button>
          <button
            onClick={async () => {
              try {
                const res = await api.refreshAccountHealth();
                if (res?.queued) {
                  toast.info(res.message || tr('账号状态刷新任务已提交'));
                } else {
                  toast.success(res?.message || tr('账号状态已刷新'));
                }
              } catch (e) {
                const eMessage = e instanceof Error ? e.message : String(e);
                toast.error(eMessage || tr('刷新状态失败'));
              }
            }}
            className="btn btn-soft-primary"
          >
            {tr('刷新账户状态')}
          </button>
          <button
            onClick={async () => {
              try {
                const res = await api.syncAllAccountTokens();
                if (res?.queued) {
                  toast.info(res.message || tr('已开始同步令牌，请稍后查看日志'));
                } else {
                  toast.success(tr('同步全部账号令牌完成'));
                }
              } catch (e) {
                const eMessage = e instanceof Error ? e.message : String(e);
                toast.error(eMessage || tr('同步失败'));
              }
            }}
            className="btn btn-soft-primary"
          >
            {tr('同步全部账号')}
          </button>
          <button onClick={openAdd} className="btn btn-primary">
            {isAdding ? tr('取消') : tr('+ 添加站点')}
          </button>
        </div>
      </div>

      <ResponsiveFilterPanel
        isMobile={isMobile}
        mobileOpen={showMobileTools}
        onMobileClose={() => setShowMobileTools(false)}
        mobileTitle={tr('站点排序与操作')}
        mobileContent={(
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{tr('排序方式')}</div>
              <ModernSelect
                value={sortMode}
                onChange={handleSortModeChange}
                options={[
                  { value: 'custom', label: tr('默认排序') },
                  { value: 'balance-desc', label: tr('余额高到低') },
                  { value: 'balance-asc', label: tr('余额低到高') },
                ]}
                placeholder={tr('默认排序')}
              />
            </div>
          </div>
        )}
      />

      <div className="info-tip" style={{ marginBottom: 12 }}>
        {tr('站点倍率 = 全局权重 × 下游 API Key 站点倍率；数值越大越容易被选中。建议 0.5-3，默认 1，长期不超过 5。')}
      </div>

      <DeleteConfirmModal
        open={Boolean(deleteConfirm)}
        onClose={() => setDeleteConfirm(null)}
        onConfirm={confirmDelete}
        title={tr('确认删除站点')}
        confirmText={tr('确认删除')}
        loading={Boolean(deleteConfirm?.siteId && deleting === deleteConfirm.siteId)}
        description={<>{tr('确定要删除站点')} <strong>{deleteConfirm?.siteName || `#${deleteConfirm?.siteId}`}</strong> {tr('吗？')}</>}
      />

      {createdSiteForChoice && (
        <SiteCreatedModal
          siteName={createdSiteForChoice.name}
          initialSegment={resolveInitialConnectionSegment(createdSiteForChoice.platform)}
          sessionLabel={resolveSiteCreatedSessionLabel(createdSiteForChoice.platform)}
          onChoice={handleSiteCreatedChoice}
          onClose={() => {
            setCreatedSiteForChoice(null);
            closeEditor();
            load();
          }}
        />
      )}

      {activeEditor && (
        <CenteredModal
          open={Boolean(editor)}
          onClose={closeEditor}
          title={(
            <div style={{ fontSize: 14, fontWeight: 600 }}>
              {isEditing ? tr('编辑站点') : tr('添加站点')}
            </div>
          )}
          maxWidth={920}
          bodyStyle={{
            maxHeight: isMobile ? '78vh' : '72vh',
            overflowY: 'auto',
            display: 'flex',
            flexDirection: 'column',
            gap: 12,
          }}
          footer={(
            <>
       <button onClick={closeEditor} className="btn btn-ghost btn-outline" >
                {tr('取消')}
              </button>
              <button
                onClick={handleSave}
                disabled={saving || !String(form.name ?? '').trim() || !String(form.url ?? '').trim()}
                className="btn btn-primary"
              >
                {saving ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : (isEditing ? tr('保存修改') : tr('保存站点'))}
              </button>
            </>
          )}
        >
          <ResponsiveFormGrid>
            <input
              aria-label={tr('站点名称')}
              placeholder={tr('站点名称')}
              value={form.name}
              onChange={(e) => setForm((prev) => ({ ...prev, name: e.target.value }))}
              style={formInputStyle}
            />
            {!selectedOauthProvider && (
              <div style={{ display: 'flex', gap: 8, flexDirection: isMobile ? 'column' : 'row' }}>
                <input
                  aria-label={tr('主站点 URL')}
                  data-testid="site-primary-url-input"
                  placeholder={tr('准确主站点 URL（面板/登录/签到地址，如 https://nih.cc）')}
                  value={form.url}
                  onChange={(e) => setForm((prev) => ({ ...prev, url: e.target.value }))}
                  onBlur={() => {
                    if (String(form.url ?? '').trim() && !normalizedFormPlatform) {
                      handleDetect({ silent: true });
                    }
                  }}
                  style={{ ...formInputStyle, flex: 1 }}
                />
                <button
                  onClick={() => { void handleDetect(); }}
                  disabled={detecting || !String(form.url ?? '').trim()}
                  className="btn btn-ghost"
                  style={{ padding: '10px 14px', minWidth: 96, border: '1px solid var(--color-border)' }}
                >
                  {detecting ? <><span className="spinner spinner-sm" /> {tr('检测中')}</> : tr('自动检测')}
                </button>
              </div>
            )}
            <div
              style={{
                border: `1px solid ${normalizedFormPlatform ? 'color-mix(in srgb, var(--color-primary) 28%, var(--color-border))' : 'var(--color-border)'}`,
                borderRadius: 'var(--radius-sm)',
                background: 'var(--color-bg-inset)',
                boxShadow: normalizedFormPlatform ? '0 0 0 2px color-mix(in srgb, var(--color-primary) 10%, transparent)' : 'none',
                transition: 'border-color 0.2s ease, box-shadow 0.2s ease',
              }}
            >
              <ModernSelect
                data-testid="site-platform-select"
                value={platformSelectValue}
                onChange={(value) => {
                  if (value.startsWith('preset:')) {
                    const preset = getSiteInitializationPreset(value.slice('preset:'.length));
                    if (!preset) return;
                    setSelectedInitializationPresetId(preset.id);
                    setForm((prev) => {
                      const currentUrl = String(prev.url ?? '').trim();
                      const shouldFillDefaultUrl = !currentUrl
                        || (selectedInitializationPreset?.defaultUrl && currentUrl === selectedInitializationPreset.defaultUrl);
                      return {
                        ...prev,
                        platform: preset.platform,
                        url: shouldFillDefaultUrl && preset.defaultUrl ? preset.defaultUrl : prev.url,
                      };
                    });
                    return;
                  }
                  setForm((prev) => ({
                    ...prev,
                    platform: value,
                  }));
                  setSelectedInitializationPresetId(null);
                }}
                options={platformOptions}
                placeholder={tr('平台类型（可自动检测）')}
              />
            </div>
          </ResponsiveFormGrid>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
            {selectedOauthProvider
              ? tr('该平台使用 OAuth 授权，官方连接地址已自动配置。')
              : tr('主站点/面板/登录地址，用于登录、签到、面板接口和系统访问令牌管理；不要把 OpenAI/Gemini 请求路径填到这里，API 请求地址不同时请填到下方 API 请求地址池。')}
          </div>
          {primarySiteUrlAnalysis.action === 'auto_strip_known_api_suffix' && primarySiteUrlAnalysis.persistedUrl ? (
            <div className="alert alert-info animate-scale-in">
              <div className="alert-title">{tr('检测到常见 API 路径后缀')}</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                {tr('保存或自动检测时会将主站点 URL 规范化为')} {primarySiteUrlAnalysis.persistedUrl}{tr('。')}
              </div>
            </div>
          ) : null}
          {primarySiteUrlAnalysis.action === 'preserve_api_path' && primarySiteUrlAnalysis.persistedUrl ? (
            <div className="alert alert-warning animate-scale-in">
              <div className="alert-title">{tr('请确认主站点 URL')}</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                {tr('URL 已含 /api 路径，原样保留；请确认这是主站点地址而非 API 请求地址，后者请填到下方 API 请求地址池。')}
              </div>
            </div>
          ) : null}
          {primarySiteUrlAnalysis.action === 'preserve_unknown_path' && primarySiteUrlAnalysis.persistedUrl ? (
            <div className="alert alert-warning animate-scale-in">
              <div className="alert-title">{tr('请确认主站点 URL')}</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                {tr('URL 含额外路径，原样保留；请确认这是主站点地址而非 API 请求地址。')}
              </div>
            </div>
          ) : null}
          <div
            style={{
              display: selectedOauthProvider ? 'none' : 'flex',
              flexDirection: 'column',
              gap: 10,
              padding: 12,
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              background: 'color-mix(in srgb, var(--color-surface) 82%, transparent)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>{tr('API 请求地址池')}</div>
              <button
                type="button"
                onClick={addApiEndpointRow}
                className="btn btn-ghost btn-outline"
              >{tr('+ 添加 API 地址')}</button>
            </div>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>{tr('仅用于 `/v1/*`、模型发现和 API Key 验证。不填时跟随主站点 URL；多条地址按列表顺序轮询，禁用的地址不参与调度。')}</div>
            {form.apiEndpoints.map((endpoint, index) => (
              <div
                key={endpoint.draftId || `site-api-endpoint-draft-${index}`}
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 8,
                  padding: 10,
                  border: '1px solid var(--color-border-light)',
                  borderRadius: 'var(--radius-sm)',
                  background: 'var(--color-bg-inset)',
                }}
              >
                <div style={{ display: 'flex', gap: 8, flexDirection: isMobile ? 'column' : 'row', alignItems: isMobile ? 'stretch' : 'center' }}>
                  <input
                    placeholder={apiEndpointGhostPlaceholder}
                    value={endpoint.url}
                    onChange={(e) => updateApiEndpointRow(index, { url: e.target.value })}
                    style={{ ...formInputStyle, flex: 1, fontFamily: 'var(--font-mono)' }}
                  />
                  <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--color-text-secondary)' }}>
                    <input
                      type="checkbox"
                      checked={endpoint.enabled !== false}
                      onChange={(e) => updateApiEndpointRow(index, { enabled: e.target.checked })}
                    />
                    {tr('启用')}
                  </label>
                </div>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', fontSize: 11, color: 'var(--color-text-muted)' }}>
                    <span>顺序 #{index + 1}</span>
                    {endpoint.cooldownUntil ? <span>冷却至 {formatDateTimeLocal(endpoint.cooldownUntil)}</span> : null}
                    {endpoint.lastFailureReason ? <span>最近失败: {endpoint.lastFailureReason}</span> : null}
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      onClick={() => moveApiEndpointRow(index, 'up')}
                      disabled={index === 0}
                      className="btn btn-link btn-link-muted"
                    >{tr('上移')}</button>
                    <button
                      type="button"
                      onClick={() => moveApiEndpointRow(index, 'down')}
                      disabled={index >= form.apiEndpoints.length - 1}
                      className="btn btn-link btn-link-muted"
                    >{tr('下移')}</button>
                    <button
                      type="button"
                      onClick={() => removeApiEndpointRow(index)}
                      className="btn btn-link btn-link-danger"
                    >
                      {tr('删除')}
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
          <div
            style={{
              display: selectedOauthProvider ? 'none' : 'flex',
              flexDirection: 'column',
              gap: 10,
              padding: 12,
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              background: 'color-mix(in srgb, var(--color-surface) 82%, transparent)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>{tr('站点自定义请求头')}</div>
              <button
                type="button"
                onClick={addCustomHeaderRow}
                className="btn btn-ghost btn-outline"
              >{tr('+ 添加请求头')}</button>
            </div>
            {form.customHeaders.map((header, index) => (
              <div
                key={`custom-header-${index}`}
                style={{
                  display: 'flex',
                  gap: 8,
                  flexDirection: isMobile ? 'column' : 'row',
                  alignItems: isMobile ? 'stretch' : 'center',
                }}
              >
                <input
                  aria-label={`自定义请求头 ${index + 1} 名称`}
                  placeholder={tr('Header 名称')}
                  value={header.key}
                  onChange={(e) => updateCustomHeaderRow(index, 'key', e.target.value)}
                  style={{ ...formInputStyle, flex: 1, fontFamily: 'var(--font-mono)' }}
                />
                <input
                  aria-label={`自定义请求头 ${index + 1} 值`}
                  placeholder={tr('Header 值')}
                  value={header.value}
                  onChange={(e) => updateCustomHeaderRow(index, 'value', e.target.value)}
                  style={{ ...formInputStyle, flex: 1, fontFamily: 'var(--font-mono)' }}
                />
                <button
                  type="button"
                  onClick={() => removeCustomHeaderRow(index)}
                  className="btn btn-link btn-link-danger"
                  style={isMobile ? { alignSelf: 'flex-end' } : undefined}
                >
                  {tr('删除')}
                </button>
              </div>
            ))}
            <label style={{
              display: 'flex',
              alignItems: 'flex-start',
              gap: 10,
              padding: '10px 12px',
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              background: 'var(--color-bg-inset)',
              color: 'var(--color-text-primary)',
              fontSize: 13,
            }}>
              <input
                type="checkbox"
                checked={isBrowserUaModeEnabled(form)}
                onChange={(e) => {
                  setForm((prev) => applyBrowserUaMode(prev, e.target.checked));
                }}
                style={{ marginTop: 2 }}
              />
              <span style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <span>{tr('浏览器 UA（绕过 Cloudflare / WAF 拦截）')}</span>
                <span style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.5 }}>
                  {tr('用于被 Cloudflare/WAF 拦截（403/1010）的站点：自动添加浏览器 User-Agent，并允许覆盖同名出站请求头。')}
                </span>
              </span>
            </label>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
              {tr('按 key/value 逐行填写；留空行自动忽略，同名请求头不可重复。')}
            </div>
          </div>

          <div style={{ display: selectedOauthProvider ? 'none' : 'grid', gridTemplateColumns: '1fr', gap: 12 }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, cursor: 'pointer', padding: 14, border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)' }}>
              <input
                type="checkbox"
                checked={form.unredacted}
                onChange={(e) => setForm((prev) => ({ ...prev, unredacted: e.target.checked }))}
              />
              {tr('从不脱敏本站请求（用于自己的中转服务）')}
            </label>
            <div style={{ padding: 14, border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', background: 'color-mix(in srgb, var(--color-surface) 82%, transparent)' }}>
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 4 }}>{tr('请求体参数覆盖（paramOverride）')}</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.5, marginBottom: 8 }}>{tr('JSON 对象，转发请求时合并进上游请求体（顶层字段覆盖客户端传参）。例如：')}<code style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}>{'{"max_tokens": 64, "temperature": 0}'}</code>{tr('。留空表示不覆盖。')}</div>
              <textarea
                placeholder='{"max_tokens": 64, "temperature": 0}'
                value={form.paramOverride}
                onChange={(e) => setForm((prev) => ({ ...prev, paramOverride: e.target.value }))}
                rows={2}
                style={{
                  ...formInputStyle,
                  width: '100%',
                  fontFamily: 'var(--font-mono)',
                  resize: 'vertical',
                  minHeight: 52,
                }}
              />
            </div>
          </div>

          <ResponsiveFormGrid>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <input
                aria-label={tr('站点代理')}
                data-testid="site-proxy-url-input"
                placeholder={tr('站点代理（可选，如 http://127.0.0.1:7890 或 socks5://127.0.0.1:1080）')}
                value={form.proxyUrl}
                onChange={(e) => setForm((prev) => ({ ...prev, proxyUrl: e.target.value }))}
                style={formInputStyle}
              />
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{tr('HTTP/SOCKS 代理地址，填写后该站点的出站请求将通过此代理。留空则直连。')}</div>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <input
                placeholder={tr('站点全局权重（默认 1）')}
                value={form.globalWeight}
                onChange={(e) => setForm((prev) => ({ ...prev, globalWeight: e.target.value }))}
                style={formInputStyle}
              />
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>{tr('越大越容易被路由选中。建议 0.5-3，默认 1。')}</div>
            </div>
          </ResponsiveFormGrid>
        </CenteredModal>
      )}

      <div className="card" style={{ overflowX: 'auto', paddingBottom: 12 }}>
        {!loaded ? (
          // 首次加载显示骨架：加载期 sites 为空，若走空态分支会先画一帧
          // 「暂无站点」再换成列表（移动端可见的闪烁之一）。
          <div
            aria-busy="true"
            style={{ padding: 16, display: 'flex', flexDirection: 'column', gap: 10 }}
          >
            <div className="skeleton" style={{ width: '100%', height: 64, borderRadius: 'var(--radius-md)' }} />
            <div className="skeleton" style={{ width: '100%', height: 64, borderRadius: 'var(--radius-md)' }} />
            <div className="skeleton" style={{ width: '100%', height: 64, borderRadius: 'var(--radius-md)' }} />
          </div>
        ) : sites.length > 0 ? (
          <DndContext
            sensors={siteSortSensors}
            collisionDetection={closestCenter}
            onDragStart={handleSiteDragStart}
            onDragOver={handleSiteDragOver}
            onDragCancel={clearSiteDragState}
            onDragEnd={handleSiteDragEnd}
          >
            <SortableContext items={sortableContextItems} strategy={verticalListSortingStrategy}>
          {isMobile ? (
            <div className="mobile-card-list">
              <SitePageDropBand
                direction="prev"
                active={canDropToPrevPage}
                label={`放到上一页末尾（第 ${safePage - 1} 页）`}
              />
              {pagedSites.map((site) => {
                const isExpanded = expandedSiteIds.includes(site.id);
                return (
                  <SortableSiteMobileItem
                    key={site.id}
                    id={site.id}
                    label={site.name}
                    disabled={sortMode !== 'custom' || orderingSiteId !== null}
                    dropPosition={getSiteDropPosition(site.id)}
                  >
                  <MobileCard
                    title={(
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6, minWidth: 0 }}>
                          <span data-i18n-skip>{site.name || '-'}</span>
                          <SiteOutboundFlags
                            proxyUrl={site.proxyUrl}
                            customHeaders={site.customHeaders}
                            customHeadersOverrideRequestHeaders={site.customHeadersOverrideRequestHeaders}
                          />
                        </span>
                        {site.url ? (
                          <a
                            href={site.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="sites-url-link"
                            style={{
                              fontSize: 12,
                              fontFamily: 'var(--font-mono)',
                              color: 'var(--color-primary)',
                              textDecoration: 'underline',
                              wordBreak: 'break-all',
                            }}
                          >
                            {site.url}
                          </a>
                        ) : null}
                      </div>
                    )}
                    footerActions={(
                      <>
                        <button
                          type="button"
                          onClick={() => navigate(`/sites/${site.id}`, { state: { fromSearch: location.search } })}
                          className="btn btn-link btn-link-primary"
                        >{tr('详情')}</button>
                        <button
                          type="button"
                          onClick={() => toggleSiteDetails(site.id)}
                          className="btn btn-link"
                        >
                          {isExpanded ? tr('收起') : tr('展开')}
                        </button>
                        <button
                          onClick={() => handleOpenSiteApiKey(site)}
                          className="btn btn-link btn-link-primary"
                        >{tr('添加 Key')}</button>
                        <button
                          onClick={() => openEdit(site)}
                          className="btn btn-link btn-link-primary"
                        >{tr('编辑')}</button>
                        <button
                          onClick={() => handleToggleStatus(site)}
                          disabled={togglingSiteId === site.id}
                          className={`btn btn-link ${site.status === 'disabled' ? 'btn-link-primary' : 'btn-link-warning'}`}
                        >
                          {togglingSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.status === 'disabled' ? tr('启用') : tr('禁用'))}
                        </button>
                      </>
                    )}
                  >
                    <MobileField
                      label={tr('状态')}
                      value={(
                        <StatusPill badgeClass={site.status === 'disabled' ? 'badge-muted' : 'badge-success'} style={{ fontSize: 11 }}>
                          {site.status === 'disabled' ? tr('禁用') : tr('启用')}
                        </StatusPill>
                      )}
                    />
                    <MobileField
                      label={tr('平台')}
                      value={(
                        <span className={`badge ${platformBadgeClass(site.platform)}`} style={{ fontSize: 11 }}>
                          {site.platform || '-'}
                        </span>
                      )}
                    />
                    <MobileField
                      label={tr('余额')}
                      value={(
                        <SiteBalanceDisplay
                          balance={site.totalBalance}
                          todayReward={site.todayReward}
                          todaySpend={site.todaySpend}
                          summary={site.subscriptionSummary}
                          align="end"
                        />
                      )}
                    />
                    <MobileField
                      label={tr('健康')}
                      value={(
                        <StatusPill
                          badgeClass={site.healthState?.state === 'healthy'
                            ? 'badge-success'
                            : site.healthState?.state === 'unhealthy'
                              ? 'badge-danger'
                              : site.healthState?.state === 'degraded'
                                ? 'badge-warning'
                                : 'badge-muted'}
                          title={site.healthState?.reason || tr('尚未检测')}
                          style={{ fontSize: 11 }}
                        >
                          {site.healthState?.state === 'healthy'
                            ? tr('正常')
                            : site.healthState?.state === 'unhealthy'
                              ? tr('异常')
                              : site.healthState?.state === 'degraded'
                                ? tr('降级')
                                : site.healthState?.state === 'disabled'
                                  ? tr('禁用')
                                  : tr('未检测')}
                        </StatusPill>
                      )}
                    />
                    <MobileField label={tr('权重')} value={(site.globalWeight || 1).toFixed(2)} />
                    <MobileField
                      label={tr('连接')}
                      value={(
                        <span
                          className="sites-connection-summary"
                          style={{ fontSize: 11, color: 'var(--color-text-secondary)' }}
                        >
                          <SiteConnectionStats stats={site.connectionStats} disabledModels={site.disabledModels} />
                        </span>
                      )}
                    />
                    {isExpanded ? (
                      <div className="mobile-card-extra">
                        <MobileField
                          label={tr('主站点 URL')}
                          stacked
                          value={site.url ? (
                            <a
                              href={site.url}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="sites-url-link"
                              style={{
                                fontSize: 12,
                                fontFamily: 'var(--font-mono)',
                                color: 'var(--color-primary)',
                                textDecoration: 'underline',
                                wordBreak: 'break-all',
                              }}
                            >
                              {site.url}
                            </a>
                          ) : '-'}
                        />
                        {getConfiguredSiteApiEndpoints(site).length > 0 ? (
                          <MobileField
                            label={tr('API 请求地址')}
                            stacked
                            value={(
                              <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                                {getConfiguredSiteApiEndpoints(site).map((endpoint, endpointIndex) => (
                                  <span
                                    key={`mobile-site-endpoint-${site.id}-${endpoint.id ?? endpointIndex}`}
                                    style={{
                                      fontSize: 11,
                                      fontFamily: 'var(--font-mono)',
                                      color: endpoint.enabled === false ? 'var(--color-text-muted)' : 'var(--color-text-secondary)',
                                      wordBreak: 'break-all',
                                    }}
                                  >
                                    {endpoint.url}
                                    {endpoint.enabled === false ? tr('（已禁用）') : ''}
                                  </span>
                                ))}
                              </div>
                            )}
                          />
                        ) : null}
                        <MobileField
                          label={tr('创建时间')}
                          value={formatDateTimeLocal(site.createdAt)}
                        />
                        <div className="mobile-card-actions">
                          <button
                            onClick={() => handleTogglePin(site)}
                            disabled={pinningSiteId === site.id}
                            className={`btn btn-link ${site.isPinned ? 'btn-link-warning' : 'btn-link-primary'}`}
                          >
                            {pinningSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.isPinned ? tr('取消置顶') : tr('置顶'))}
                          </button>
                          <button
                            onClick={() => handleDelete(site)}
                            disabled={deleting === site.id}
                            className="btn btn-link btn-link-danger"
                          >
                            {deleting === site.id ? <span className="spinner spinner-sm" /> : null}
                            {tr('删除')}
                          </button>
                        </div>
                      </div>
                    ) : null}
                  </MobileCard>
                  </SortableSiteMobileItem>
                );
              })}
              <SitePageDropBand
                direction="next"
                active={canDropToNextPage}
                label={`放到下一页开头（第 ${safePage + 1} 页）`}
              />
            </div>
          ) : (
            <div className="sites-sort-area">
            <SitePageDropBand
              direction="prev"
              active={canDropToPrevPage}
              label={`放到上一页末尾（第 ${safePage - 1} 页）`}
            />
            <div className="sites-desktop-table-wrap" ref={sitesTableWrapRef}>
            <table className="data-table sites-table">
              <thead>
                <tr>
                  <th>{tr('名称')}</th>
                  <th>{tr('创建时间')}</th>
                  <th>{tr('余额')}</th>
                  <th>{tr('状态')}</th>
                  <th>{tr('健康')}</th>
                  <th>{tr('权重')}</th>
                  <th>{tr('平台')}</th>
                  <th>{tr('连接')}</th>
                  <th className="sites-actions-col">{tr('操作')}</th>
                </tr>
              </thead>
              <tbody>
                {pagedSites.map((site, i) => (
                  <SortableSiteTableRow
                    key={site.id}
                    id={site.id}
                    label={site.name}
                    disabled={sortMode !== 'custom' || orderingSiteId !== null}
                    dropPosition={getSiteDropPosition(site.id)}
                    rowRef={(node) => {
                      if (node) rowRefs.current.set(site.id, node);
                      else rowRefs.current.delete(site.id);
                    }}
                    className={`animate-slide-up stagger-${Math.min(i + 1, 5)} ${highlightSiteId === site.id ? 'row-focus-highlight' : ''}`.trim()}
                  >
                    <td className="sites-name-col" style={{ fontWeight: 600 }}>
                      <div className="sites-name-cell">
                        <div className="sites-name-primary" data-i18n-skip>
                          <a
                            href={site.url}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="sites-name-link"
                            title={site.name}
                          >
                            {site.name}
                          </a>
                          <SiteOutboundFlags
                            proxyUrl={site.proxyUrl}
                            customHeaders={site.customHeaders}
                            customHeadersOverrideRequestHeaders={site.customHeadersOverrideRequestHeaders}
                          />
                        </div>
                        {(() => {
                          const endpoints = getConfiguredSiteApiEndpoints(site);
                          const enabledCount = endpoints.filter((item) => item.enabled !== false).length;
                          // 默认态（无独立地址 / 单地址全启用）无需徽章；仅在有多地址或存在禁用时提示
                          if (endpoints.length === 0 || (endpoints.length === 1 && enabledCount === 1)) return null;
                          const allEnabled = enabledCount === endpoints.length;
                          return (
                            <span className={`badge ${allEnabled ? 'badge-info' : 'badge-warning'}`} style={{ fontSize: 11 }}>
                              {tr('API 地址')} {enabledCount}/{endpoints.length} {tr('条启用')}
                            </span>
                          );
                        })()}
                      </div>
                    </td>
                    <td style={{ color: 'var(--color-text-secondary)', fontVariantNumeric: 'tabular-nums' }}>
                      {formatDateTimeLocal(site.createdAt)}
                    </td>
                    <td className="site-balance-cell">
                      <SiteBalanceDisplay
                        balance={site.totalBalance}
                        todayReward={site.todayReward}
                        todaySpend={site.todaySpend}
                        summary={site.subscriptionSummary}
                      />
                    </td>
                    <td>
                      <StatusPill badgeClass={site.status === 'disabled' ? 'badge-muted' : 'badge-success'} style={{ fontSize: 11 }}>
                        {site.status === 'disabled' ? tr('禁用') : tr('启用')}
                      </StatusPill>
                    </td>
                    <td title={site.healthState?.reason || tr('尚未检测')}>
                      <StatusPill
                        badgeClass={site.healthState?.state === 'healthy'
                          ? 'badge-success'
                          : site.healthState?.state === 'unhealthy'
                            ? 'badge-danger'
                            : site.healthState?.state === 'degraded'
                              ? 'badge-warning'
                              : 'badge-muted'}
                        style={{ fontSize: 11 }}
                      >
                        {site.healthState?.state === 'healthy'
                          ? tr('正常')
                          : site.healthState?.state === 'unhealthy'
                            ? tr('异常')
                            : site.healthState?.state === 'degraded'
                              ? tr('降级')
                              : site.healthState?.state === 'disabled'
                                ? tr('禁用')
                                : tr('未检测')}
                      </StatusPill>
                    </td>
                    <td style={{ fontVariantNumeric: 'tabular-nums', fontWeight: 600 }}>
                      {(site.globalWeight || 1).toFixed(2)}
                    </td>
                    <td>
                      <a
                        href={site.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ textDecoration: 'none' }}
                      >
                        <span className={`badge ${platformBadgeClass(site.platform)}`}>
                          {site.platform || '-'}
                        </span>
                      </a>
                    </td>
                    <td>
                      <div
                        className="sites-connection-summary"
                        style={{ fontSize: 11, color: 'var(--color-text-secondary)' }}
                      >
                        <SiteConnectionStats stats={site.connectionStats} disabledModels={site.disabledModels} />
                      </div>
                    </td>
                    <td className="sites-actions-cell">
                      <div className="sites-row-actions">
                        <button
                          onClick={() => navigate(`/sites/${site.id}`, { state: { fromSearch: location.search } })}
                          className="btn btn-link btn-link-primary"
                        >{tr('详情')}</button>
                        <button
                          onClick={() => handleTogglePin(site)}
                          disabled={pinningSiteId === site.id}
                          className={`btn btn-link ${site.isPinned ? 'btn-link-warning' : 'btn-link-primary'}`}
                        >
                          {pinningSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.isPinned ? tr('取消置顶') : tr('置顶'))}
                        </button>
                        <button
                          onClick={() => handleOpenSiteApiKey(site)}
                          className="btn btn-link btn-link-primary"
                        >{tr('添加 Key')}</button>
                        <button
                          onClick={() => openEdit(site)}
                          className="btn btn-link btn-link-primary"
                        >{tr('编辑')}</button>
                        <button
                          onClick={() => handleToggleStatus(site)}
                          disabled={togglingSiteId === site.id}
                          className={`btn btn-link ${site.status === 'disabled' ? 'btn-link-primary' : 'btn-link-warning'}`}
                        >
                          {togglingSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.status === 'disabled' ? tr('启用') : tr('禁用'))}
                        </button>
                        <button
                          onClick={() => handleDelete(site)}
                          disabled={deleting === site.id}
                          className="btn btn-link btn-link-danger"
                        >
                          {deleting === site.id ? <span className="spinner spinner-sm" /> : null}
                          {tr('删除')}
                        </button>
                      </div>
                    </td>
                  </SortableSiteTableRow>
                ))}
              </tbody>
            </table>
            </div>
            <SitePageDropBand
              direction="next"
              active={canDropToNextPage}
              label={`放到下一页开头（第 ${safePage + 1} 页）`}
            />
            </div>
          )}
            </SortableContext>
          </DndContext>
        ) : (
          <div className="empty-state">
            <svg className="empty-state-icon" fill="none" viewBox="0 0 24 24" stroke="currentColor">
              <path
                strokeLinecap="round"
                strokeLinejoin="round"
                strokeWidth={1}
                d="M21 12a9 9 0 01-9 9m9-9a9 9 0 00-9-9m9 9H3m9 9a9 9 0 01-9-9m9 9c1.657 0 3-4.03 3-9s-1.343-9-3-9m0 18c-1.657 0-3-4.03-3-9s1.343-9 3-9"
              />
            </svg>
            <div className="empty-state-title">{tr('暂无站点')}</div>
            <div className="empty-state-desc">{tr('点击“+ 添加站点”开始使用。')}</div>
          </div>
        )}
        <PaginationControls
          page={safePage}
          totalPages={totalPages}
          onPageChange={(next) => {
            setPage(next);
            const targetPage = typeof next === 'function' ? next(safePage) : next;
            const params = new URLSearchParams(location.search);
            params.set('page', String(targetPage));
            navigate({ pathname: location.pathname, search: params.toString() }, { replace: true });
          }}
          visible={showSitePagination}
          totalItems={sortedSites.length}
          pageSize={exactPageSize}
          onPageSizeChange={(next) => {
            setExactPageSize(next);
            // The pagination hook resets to page 1 when the size changes; clear
            // the stale ?page=N or the page-sync effect will use it to drag the
            // state right back to the old page.
            const params = new URLSearchParams(location.search);
            if (params.get('page') !== null) {
              params.delete('page');
              navigate({ pathname: location.pathname, search: params.toString() }, { replace: true });
            }
          }}
        />
      </div>
    </div>
  );
}
