import { usesManagementKey } from '../domain/modelKey.js';
import { formInputStyle } from '../components/formStyles.js';
/**
 * @Author: 橘子
 * @Project_description: Metapi 站点管理页
 * @Description: 代码是我抄的，不会也是真的
 */
import { useEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import CheckinDetectionPanel from './sites/CheckinDetectionPanel.js';
import type { CheckinDetection } from '../../shared/checkinDetection.js';
import { api, type SiteCheckinPreset } from '../api.js';
import { getAuthToken } from '../authSession.js';
import { getBrand } from '../components/BrandIcon.js';
import CenteredModal from '../components/CenteredModal.js';
import ResponsiveFilterPanel from '../components/ResponsiveFilterPanel.js';
import EnabledOnlyToggle from '../components/EnabledOnlyToggle.js';
import { useStoredBoolean } from '../components/useStoredBoolean.js';
import { SITES_ENABLED_ONLY_STORAGE_KEY } from '../appLocalState.js';
import ResponsiveBatchActionBar from '../components/ResponsiveBatchActionBar.js';
import { useToast } from '../components/Toast.js';
import ModernSelect from '../components/ModernSelect.js';
import { MobileCard, MobileField } from '../components/MobileCard.js';
import ResponsiveFormGrid from '../components/ResponsiveFormGrid.js';
import { useIsMobile } from '../components/useIsMobile.js';
import DeleteConfirmModal from '../components/DeleteConfirmModal.js';
import SiteCreatedModal from '../components/SiteCreatedModal.js';
import { formatDateTimeLocal } from './helpers/checkinLogTime.js';
import { clearFocusParams, readFocusSiteId } from './helpers/navigationFocus.js';
import { formatMessage, tr } from '../i18n.js';
import { buildCustomReorderUpdates, sortItemsForDisplay, type SortMode } from './helpers/listSorting.js';
import { shouldIgnoreRowSelectionClick, toggleSelectAllVisible } from './helpers/rowSelection.js';
import { ordinarySiteName, requiresOAuth, sitePlatformFields, siteProvider } from '../domain/siteConnection.js';
import { resolveInitialConnectionSegment } from './helpers/defaultConnectionSegment.js';
import {
  buildSiteSaveAction,
  emptySiteApiEndpoint,
  emptySiteCustomHeader,
  emptySiteForm,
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
  listSiteInitializationPresets,
} from '../../shared/siteInitializationPresets.js';
import { analyzePrimarySiteUrl } from '../../shared/sitePrimaryUrl.js';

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
  externalCheckinUrl?: string | null;
  checkinPreset?: string | null;
  checkinDetection?: CheckinDetection | null;
  platform?: string;
  status?: string;
  proxyUrl?: string | null;
  useSystemProxy?: boolean;
  customHeaders?: string | null;
  preserveOriginalContent?: boolean;
  customHeadersOverrideRequestHeaders?: boolean | null;
  globalWeight?: number;
  maxConcurrency?: number;
  isPinned?: boolean;
  sortOrder?: number;
  totalBalance?: number;
  oauthAccountCount?: number;
  subscriptionSummary?: SiteSubscriptionSummary | null;
  createdAt?: string;
  postRefreshProbeEnabled?: boolean;
  postRefreshProbeModel?: string | null;
  postRefreshProbeScope?: string | null;
  postRefreshProbeLatencyThresholdMs?: number | null;
  apiEndpoints?: Array<{
    id?: number;
    url: string;
    enabled?: boolean;
    sortOrder?: number;
    cooldownUntil?: string | null;
    lastFailureReason?: string | null;
  }>;
};

function removeFormRow<T>(rows: T[], index: number, emptyRow: () => T): T[] {
  const remaining = rows.filter((_, itemIndex) => itemIndex !== index);
  return remaining.length > 0 ? remaining : [emptyRow()];
}

function hasConfiguredCustomHeaders(customHeaders?: string | null): boolean {
  return typeof customHeaders === 'string' && customHeaders.trim().length > 0;
}

function getConfiguredSiteApiEndpoints(site?: Pick<SiteRow, 'apiEndpoints'> | null) {
  return Array.isArray(site?.apiEndpoints)
    ? site.apiEndpoints.filter((item) => typeof item?.url === 'string' && item.url.trim())
    : [];
}

function buildSiteApiEndpointSummary(site?: Pick<SiteRow, 'apiEndpoints'> | null): string {
  const endpoints = getConfiguredSiteApiEndpoints(site);
  if (endpoints.length <= 0) return '跟随主站点 URL';
  const enabledCount = endpoints.filter((item) => item.enabled !== false).length;
  return `${enabledCount}/${endpoints.length} 条启用`;
}

function formatUsd(value?: number | null): string {
  return `$${(value || 0).toFixed(2)}`;
}

/**
 * 跳转到站点对应的连接补全流程。
 */
function buildSiteConnectionSearchParams(input: {
  siteId: number;
  initializationPresetId?: string | null;
}) {
  const params = new URLSearchParams({
    create: '1',
    siteId: String(input.siteId),
  });
  if (input.initializationPresetId) {
    params.set('initPreset', input.initializationPresetId);
  }
  return params;
}

function formatSubscriptionDate(value?: string | null): string {
  if (!value) return '';
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return value;
  return new Date(parsed).toISOString().slice(0, 10);
}

function formatRemainingDuration(value?: string | null): string | null {
  if (!value) return null;
  const targetMs = Date.parse(value);
  if (!Number.isFinite(targetMs)) return null;
  const deltaMs = targetMs - Date.now();
  if (deltaMs <= 0) return '已到期';

  const minuteMs = 60 * 1000;
  const hourMs = 60 * minuteMs;
  const dayMs = 24 * hourMs;
  if (deltaMs >= dayMs) return `剩余${Math.ceil(deltaMs / dayMs)}天`;
  if (deltaMs >= hourMs) return `剩余${Math.ceil(deltaMs / hourMs)}小时`;
  if (deltaMs >= minuteMs) return `剩余${Math.ceil(deltaMs / minuteMs)}分钟`;
  return `剩余${Math.max(1, Math.ceil(deltaMs / 1000))}秒`;
}

function buildSubscriptionInlineValue(summary?: SiteSubscriptionSummary | null): string | null {
  if (!summary) return null;
  const remainingValue = typeof summary.totalRemainingUsd === 'number' && Number.isFinite(summary.totalRemainingUsd)
    ? formatUsd(summary.totalRemainingUsd)
    : '--';
  const usedValue = formatUsd(summary.totalUsedUsd);
  const remainingDuration = formatRemainingDuration(summary.nextExpiresAt);
  const remainingSuffix = remainingDuration ? `（${remainingDuration}）` : '';
  if (usedValue === '$0.00' && remainingValue === '--' && !remainingSuffix) return null;
  return `${remainingValue}${remainingSuffix}`;
}

function buildSubscriptionTooltip(summary?: SiteSubscriptionSummary | null): string | null {
  if (!summary) return null;
  const parts: string[] = [];
  if (summary.activeCount > 0) parts.push(`生效订阅 ${summary.activeCount} 个`);

  const planNames = Array.isArray(summary.planNames)
    ? summary.planNames.filter((item) => typeof item === 'string' && item.trim())
    : [];
  if (planNames.length > 0) parts.push(`套餐 ${planNames.join(' / ')}`);

  if (typeof summary.totalRemainingUsd === 'number' && Number.isFinite(summary.totalRemainingUsd)) {
    parts.push(`订阅余额 ${formatUsd(summary.totalRemainingUsd)}`);
  }
  parts.push(`已用 ${formatUsd(summary.totalUsedUsd)}`);

  if (typeof summary.totalMonthlyLimitUsd === 'number' && Number.isFinite(summary.totalMonthlyLimitUsd)) {
    parts.push(`总额度 ${formatUsd(summary.totalMonthlyLimitUsd)}`);
  }

  const remainingDuration = formatRemainingDuration(summary.nextExpiresAt);
  if (remainingDuration) parts.push(remainingDuration);

  if (summary.nextExpiresAt) parts.push(`到期 ${formatSubscriptionDate(summary.nextExpiresAt)}`);

  return parts.join(' | ');
}

function SiteBalanceDisplay(props: {
  balance?: number | null;
  summary?: SiteSubscriptionSummary | null;
  align?: 'start' | 'end';
}) {
  const { balance, summary, align = 'start' } = props;
  const walletBalanceText = formatUsd(balance);
  const subscriptionValue = buildSubscriptionInlineValue(summary);
  const tooltip = buildSubscriptionTooltip(summary);

  return (
    <div
      className={`site-balance-inline ${align === 'end' ? 'align-end' : ''}`.trim()}
    >
      <span className="site-balance-primary">{walletBalanceText}</span>
      {subscriptionValue ? (
        <>
          <span className="site-balance-divider">/</span>
          <span
            className="site-balance-subscription"
            data-tooltip={tooltip || undefined}
            data-tooltip-align={align === 'end' ? 'end' : 'start'}
            data-tooltip-side="top"
            tabIndex={tooltip ? 0 : undefined}
          >
            {subscriptionValue}
          </span>
        </>
      ) : null}
    </div>
  );
}

const platformColors: Record<string, string> = {
  'new-api': 'badge-info',
  sub2api: 'badge-muted',
  openrouter: 'badge-info',
  orcarouter: 'badge-warning',
  cheaperinference: 'badge-warning',
  nodecode: 'badge-warning',
  openai: 'badge-success',
  codex: 'badge-success',
  claude: 'badge-warning',
  gemini: 'badge-info',
  cliproxyapi: 'badge-info',
};

const SITE_PLATFORM_OPTIONS = [
  { value: '', label: '平台类型（可自动检测）' },
  { value: 'new-api', label: 'new-api', description: '聚合面板，适合多渠道统一管理' },
  { value: 'sub2api', label: 'sub2api', description: '订阅式中转面板，可同步套餐与余额信息' },
  { value: 'openrouter', label: 'OpenRouter', description: 'API Key / 管理 Key' },
  { value: 'orcarouter', label: 'orcarouter', description: 'OrcaRouter 官方 OpenAI 兼容网关，sk-orca- API Key 直连' },
  { value: 'cheaperinference', label: 'cheaperinference', description: 'Cheaper Inference 官方 OpenAI 兼容网关，ci_live_ API Key 直连' },
  { value: 'nodecode', label: 'nodecode', description: 'Nodecode 官方 OpenAI 兼容网关，sk-nc- API Key 直连' },
  { value: 'openai', label: 'openai', description: '通用 OpenAI 兼容接口，手填 Base URL 即可' },
  { value: 'codex', label: 'codex', description: '自建 Codex 兼容接口，使用 API Key 接入' },
  { value: 'claude', label: 'claude', description: '通用 Claude / Anthropic 兼容接口' },
  { value: 'gemini', label: 'gemini', description: '通用 Gemini / Google AI 兼容接口' },
  { value: 'cliproxyapi', label: 'cliproxyapi', description: 'CPA接入口' },
];

const CHECKIN_AUTOMATION_MODE_LABELS = new Map([
  ['automatic', '自动签到'],
  ['recognize_only', '仅识别'],
  ['conditional', '条件自动签到'],
]);

const CHECKIN_REWARD_KIND_LABELS = new Map([
  ['balance', '余额'],
  ['points', '积分'],
  ['welfare', '福利金'],
  ['expiring', '限时额度'],
]);

/** Return whether the site is configured to use a concrete check-in preset. */
function isNamedCheckinPreset(preset: string | null | undefined): boolean {
  return !!preset && preset !== 'auto' && preset !== 'none';
}

type SiteCheckinCatalogue =
  | { status: 'loading' | 'error' }
  | { status: 'ready'; presets: SiteCheckinPreset[] };

export default function Sites() {
  const location = useLocation();
  const navigate = useNavigate();
  const [sites, setSites] = useState<SiteRow[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [sortMode, setSortMode] = useState<SortMode>('custom');
  const [enabledOnly, setEnabledOnly] = useStoredBoolean(SITES_ENABLED_ONLY_STORAGE_KEY);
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
  const [checkinCatalogue, setCheckinCatalogue] = useState<SiteCheckinCatalogue>({ status: 'loading' });
  const [detecting, setDetecting] = useState(false);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<number | null>(null);
  const [togglingSiteId, setTogglingSiteId] = useState<number | null>(null);
  const [orderingSiteId, setOrderingSiteId] = useState<number | null>(null);
  const [pinningSiteId, setPinningSiteId] = useState<number | null>(null);
  const [selectedSiteIds, setSelectedSiteIds] = useState<number[]>([]);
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
  const [batchActionLoading, setBatchActionLoading] = useState(false);
  const [deleteConfirm, setDeleteConfirm] = useState<null | {
    mode: 'single' | 'batch';
    siteId?: number;
    siteName?: string;
    count?: number;
  }>(null);
  const lastEditorRef = useRef<SiteEditorState | null>(null);
  const loadingModelsSiteIdRef = useRef<number | null>(null);
  const rowRefs = useRef<Map<number, HTMLTableRowElement>>(new Map());
  const highlightTimerRef = useRef<number | null>(null);
  const toast = useToast();
  const [disabledModels, setDisabledModels] = useState<string[]>([]);
  const [disabledModelInput, setDisabledModelInput] = useState('');
  const [disabledModelsLoading, setDisabledModelsLoading] = useState(false);
  const [disabledModelsSaving, setDisabledModelsSaving] = useState(false);
  const [probeEnabled, setProbeEnabled] = useState(false);
  const [probeModel, setProbeModel] = useState('');
  const [probeScope, setProbeScope] = useState<'single' | 'all'>('single');
  const [probeSaving, setProbeSaving] = useState(false);
  const [probeLatencyThreshold, setProbeLatencyThreshold] = useState('0');
  const [probing, setProbing] = useState(false);
  type ProbeLogEntry = { time: string; text: string; color?: string };
  const [probeLog, setProbeLog] = useState<ProbeLogEntry[]>([]);
  const [probeCompleted, setProbeCompleted] = useState(false);
  const probeAbortRef = useRef<AbortController | null>(null);
  const probeLogEndRef = useRef<HTMLDivElement | null>(null);
  const [availableModels, setAvailableModels] = useState<string[]>([]);
  const [disabledModelSearch, setDisabledModelSearch] = useState('');
  const initializationPresetOptions = useMemo(() => listSiteInitializationPresets(), []);
  const selectedInitializationPreset = useMemo(
    () => getSiteInitializationPreset(selectedInitializationPresetId),
    [selectedInitializationPresetId],
  );
  const primarySiteUrlAnalysis = useMemo(() => analyzePrimarySiteUrl(form.url), [form.url]);
  const hasVersionPath = /^\/v1(?:beta)?$/.test(primarySiteUrlAnalysis.matchedPath);
  const latestPrimarySiteUrlRef = useRef(form.url);
  const latestPlatformRef = useRef(form.platform);
  const latestCheckinPresetRef = useRef(form.checkinPreset);
  const latestInitializationPresetIdRef = useRef(selectedInitializationPresetId);

  useEffect(() => {
    latestPrimarySiteUrlRef.current = form.url;
  }, [form.url]);

  useEffect(() => {
    latestPlatformRef.current = form.platform;
  }, [form.platform]);

  useEffect(() => {
    latestCheckinPresetRef.current = form.checkinPreset;
  }, [form.checkinPreset]);

  useEffect(() => {
    latestInitializationPresetIdRef.current = selectedInitializationPresetId;
  }, [selectedInitializationPresetId]);

  useEffect(() => {
    if (!editor) {
      probeAbortRef.current?.abort();
      probeAbortRef.current = null;
    }
  }, [editor]);

  useEffect(() => () => {
    probeAbortRef.current?.abort();
    probeAbortRef.current = null;
  }, []);

  const disabledModelSet = useMemo(() => new Set(disabledModels), [disabledModels]);

  const brandGroups = useMemo(() => {
    const allModels = Array.from(new Set([...availableModels, ...disabledModels]));
    const groups = new Map<string, string[]>();
    for (const model of allModels) {
      const brand = getBrand(model);
      const brandName = brand?.name || '其他';
      if (!groups.has(brandName)) groups.set(brandName, []);
      groups.get(brandName)!.push(model);
    }
    return [...groups.entries()].sort((a, b) => {
      if (a[0] === '其他') return 1;
      if (b[0] === '其他') return -1;
      return a[0].localeCompare(b[0], undefined, { sensitivity: 'base' });
    });
  }, [availableModels, disabledModels]);

  const filteredBrandGroups = useMemo(() => {
    const q = disabledModelSearch.trim().toLowerCase();
    if (!q) return brandGroups;
    return brandGroups
      .map(([brandName, models]) => [brandName, models.filter((m) => m.toLowerCase().includes(q))] as [string, string[]])
      .filter(([, models]) => models.length > 0);
  }, [brandGroups, disabledModelSearch]);

  if (editor) lastEditorRef.current = editor;
  const activeEditor = editor || lastEditorRef.current;
  const isEditing = activeEditor?.mode === 'edit';
  const isAdding = editor?.mode === 'add';
  const editedSite = editor?.mode === 'edit' ? sites.find((site) => site.id === editor.editingSiteId) : undefined;
  const sitePlatform = form.platform.trim().toLowerCase();
  const managed = usesManagementKey(sitePlatform);
  const showCheckinUrl = !managed || !!editedSite?.externalCheckinUrl;
  const checkinPresets = checkinCatalogue.status === 'ready'
    ? checkinCatalogue.presets.filter((preset) => preset.platform === sitePlatform)
    : [];
  const hasNamedCheckinPreset = isNamedCheckinPreset(form.checkinPreset);
  const samePlatform = sitePlatform === editedSite?.platform?.trim().toLowerCase();
  const siteIdentityUnchanged = samePlatform && form.url.trim() === editedSite.url;
  const supportsCheckinPresets = sitePlatform === 'sub2api' || checkinPresets.length > 0 || (samePlatform && hasNamedCheckinPreset);
  const clearsCheckinPreset = !samePlatform && !supportsCheckinPresets
    && (hasNamedCheckinPreset || isNamedCheckinPreset(editedSite?.checkinPreset));


  const load = async () => {
    try {
      const rows = await api.getSites();
      if (!Array.isArray(rows)) throw new Error('加载站点列表失败');
      // 隐藏行仍有排序位置。只在显示与选择时过滤，排序时保留完整分组。
      setSites(rows);
    } catch {
      toast.error('加载站点列表失败');
    } finally {
      setLoaded(true);
    }
  };

  useEffect(() => {
    load();
  }, []);

  useEffect(() => {
    if (!editor) return;
    const controller = new AbortController();
    const loadCheckinPresets = async () => {
      setCheckinCatalogue({ status: 'loading' });
      try {
        const presets = await api.getSiteCheckinPresets(controller.signal);
        if (!controller.signal.aborted) {
          setCheckinCatalogue(Array.isArray(presets) ? { status: 'ready', presets } : { status: 'error' });
        }
      } catch {
        if (!controller.signal.aborted) setCheckinCatalogue({ status: 'error' });
      }
    };
    void loadCheckinPresets();
    return () => controller.abort();
  }, [editor]);

  const sortedSites = useMemo(
    () => sortItemsForDisplay(
      sites.filter((site) => !requiresOAuth(site) && (!enabledOnly || site.status !== 'disabled')),
      sortMode,
      (site) => site.totalBalance || 0,
    ),
    [sites, sortMode, enabledOnly],
  );
  const editableSiteIds = useMemo(
    () => new Set(sortedSites.filter((site) => !site.oauthAccountCount).map((site) => site.id)),
    [sortedSites],
  );
  useEffect(() => {
    setSelectedSiteIds((current) => current.filter((id) => editableSiteIds.has(id)));
  }, [editableSiteIds]);
  const allVisibleSitesSelected = editableSiteIds.size > 0 && [...editableSiteIds].every((id) => selectedSiteIds.includes(id));

  const platformOptions = useMemo(() => {
    const current = form.platform.trim();
    const genericOptions = (!current || SITE_PLATFORM_OPTIONS.some((option) => option.value === current))
      ? SITE_PLATFORM_OPTIONS
      : [
        ...SITE_PLATFORM_OPTIONS,
        { value: current, label: `${current}（当前值）` },
      ];
    const presetOptions = initializationPresetOptions.map((preset) => ({
      value: `preset:${preset.id}`,
      label: preset.label,
      description: [
        preset.defaultUrl ? '自动填充官方地址' : '',
        preset.recommendedSkipModelFetch ? 'API Key 优先初始化' : '',
      ].filter(Boolean).join(' · '),
    }));
    return [
      genericOptions[0]!,
      ...presetOptions,
      ...genericOptions.slice(1),
    ];
  }, [form.platform, initializationPresetOptions]);
  const activeInitializationPreset = selectedInitializationPreset;
  const platformSelectValue = selectedInitializationPreset ? `preset:${selectedInitializationPreset.id}` : form.platform;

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

    const row = rowRefs.current.get(focusSiteId);
    const cleanedSearch = clearFocusParams(location.search);
    if (!row) {
      navigate({ pathname: location.pathname, search: cleanedSearch }, { replace: true });
      return;
    }

    row.scrollIntoView({ behavior: 'smooth', block: 'center' });
    setHighlightSiteId(focusSiteId);
    if (highlightTimerRef.current) window.clearTimeout(highlightTimerRef.current);
    highlightTimerRef.current = window.setTimeout(() => {
      setHighlightSiteId((current) => (current === focusSiteId ? null : current));
    }, 2200);

    navigate({ pathname: location.pathname, search: cleanedSearch }, { replace: true });
  }, [loaded, location.pathname, location.search, navigate, sortedSites]);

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
    // Load disabled models and discovered models independently so a best-effort
    // availability fetch cannot wipe the existing disabled-model state.
    const loadSiteId = site.id;
    loadingModelsSiteIdRef.current = loadSiteId;
    setDisabledModelsLoading(true);
    setDisabledModels([]);
    setDisabledModelInput('');
    setAvailableModels([]);
    setDisabledModelSearch('');
    setProbeEnabled(!!site.postRefreshProbeEnabled);
    setProbeModel(typeof site.postRefreshProbeModel === 'string' ? site.postRefreshProbeModel : '');
    setProbeScope(site.postRefreshProbeScope === 'all' ? 'all' : 'single');
    setProbeLatencyThreshold(String(site.postRefreshProbeLatencyThresholdMs ?? 0));
    setProbeLog([]);
    setProbeCompleted(false);
    probeAbortRef.current?.abort();
    probeAbortRef.current = null;
    let pendingLoads = 2;
    const markLoadFinished = () => {
      pendingLoads -= 1;
      if (pendingLoads <= 0 && loadingModelsSiteIdRef.current === loadSiteId) {
        setDisabledModelsLoading(false);
      }
    };

    api.getSiteDisabledModels(site.id)
      .then((disabledRes: any) => {
        if (loadingModelsSiteIdRef.current !== loadSiteId) return;
        setDisabledModels(Array.isArray(disabledRes?.models) ? disabledRes.models : []);
      })
      .catch((err: any) => {
        console.warn('Failed to load site disabled models:', err?.message || err);
      })
      .finally(markLoadFinished);

    api.getSiteAvailableModels(site.id)
      .then((availableRes: any) => {
        if (loadingModelsSiteIdRef.current !== loadSiteId) return;
        setAvailableModels(Array.isArray(availableRes?.models) ? availableRes.models : []);
      })
      .catch((err: any) => {
        console.warn('Failed to load site available models:', err?.message || err);
      })
      .finally(markLoadFinished);
  };

  const handleAddDisabledModel = () => {
    const model = disabledModelInput.trim();
    if (!model) return;
    if (disabledModels.includes(model)) {
      toast.info(`模型 "${model}" 已在禁用列表中`);
      setDisabledModelInput('');
      return;
    }
    setDisabledModels((prev) => [...prev, model]);
    setDisabledModelInput('');
  };

  const handleSaveDisabledModels = async () => {
    if (!editor || editor.mode !== 'edit') return;
    setDisabledModelsSaving(true);
    try {
      await api.updateSiteDisabledModels(editor.editingSiteId, disabledModels, {}, 'ordinary');
      try {
        await api.rebuildRoutes(false, false);
        toast.success('禁用模型列表已保存，路由已重建');
      } catch {
        toast.error('禁用模型列表已保存，但路由重建失败，请手动刷新路由');
      }
    } catch (e: any) {
      toast.error(e.message || '保存禁用模型失败');
    } finally {
      setDisabledModelsSaving(false);
    }
  };

  const handleSaveProbeSettings = async () => {
    if (!editor || editor.mode !== 'edit') return;
    setProbeSaving(true);
    try {
      await api.updateSite(editor.editingSiteId, {
        postRefreshProbeEnabled: probeEnabled,
        postRefreshProbeModel: probeModel.trim(),
        postRefreshProbeScope: probeScope,
        postRefreshProbeLatencyThresholdMs: Math.max(0, parseInt(probeLatencyThreshold, 10) || 0),
      });
      setSites((prev) => prev.map((s) => s.id === editor.editingSiteId
        ? { ...s, postRefreshProbeEnabled: probeEnabled, postRefreshProbeModel: probeModel.trim(), postRefreshProbeScope: probeScope, postRefreshProbeLatencyThresholdMs: Math.max(0, parseInt(probeLatencyThreshold, 10) || 0) }
        : s,
      ));
      toast.success('刷新后探测设置已保存');
    } catch (e: any) {
      toast.error(e.message || '保存失败');
    } finally {
      setProbeSaving(false);
    }
  };

  const handleProbeNow = async () => {
    if (!editor || editor.mode !== 'edit') return;
    const siteId = editor.editingSiteId;
    const now = () => new Date().toLocaleTimeString('zh-CN', { hour12: false });
    const addLog = (text: string, color?: string) =>
      setProbeLog((prev) => [...prev, { time: now(), text, color }]);

    probeAbortRef.current?.abort();
    const controller = new AbortController();
    probeAbortRef.current = controller;
    setProbing(true);
    setProbeLog([]);
    setProbeCompleted(false);

    try {
      const token = getAuthToken(localStorage);
      const params = new URLSearchParams({ scope: probeScope, siteScope: 'ordinary' });
      if (probeScope === 'single' && probeModel.trim()) params.set('modelName', probeModel.trim());
      const threshold = parseInt(probeLatencyThreshold, 10);
      if (Number.isFinite(threshold) && threshold > 0) params.set('latencyThresholdMs', String(threshold));

      const res = await fetch(`/api/sites/${siteId}/probe-stream?${params}`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
        signal: controller.signal,
      });

      if (!res.ok || !res.body) {
        let errMsg = `连接失败 (HTTP ${res.status})`;
        try { const j = await res.json() as any; errMsg = j?.error || j?.message || errMsg; } catch { /* ignore */ }
        addLog(errMsg, 'var(--color-error, #ef4444)');
        toast.error(errMsg);
        return;
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buf = '';

      const handleSseEvent = (type: string, rawData: string) => {
        try {
          const d = JSON.parse(rawData);
          if (type === 'start') {
            addLog(`开始探测，范围：${d.scope === 'all' ? '全部模型' : '指定模型'}，共 ${d.modelsCount} 个`);
          } else if (type === 'model') {
            const s = d.status === 'supported' ? '✓ 可用'
              : d.status === 'unsupported'
                ? (d.latencyExceeded ? `✗ 延迟超限 (${d.latencyMs}ms)` : '✗ 不可用')
              : d.status === 'skipped' ? '— 已跳过'
              : '✗ 不可用';
            const lat = d.latencyMs != null && d.status !== 'skipped' ? ` (${d.latencyMs}ms)` : '';
            const c = d.status === 'supported' ? 'var(--color-success, #22c55e)'
              : d.status === 'skipped' ? 'var(--color-text-muted)'
              : 'var(--color-error, #ef4444)';
            const reasonText = (() => {
              if (!d.reason || d.status === 'supported' || d.status === 'skipped') return '';
              const r = d.reason;
              if (/timeout/i.test(r)) return '超时';
              if (/missing credential|no.*token/i.test(r)) return '无 Token';
              if (/no compatible.*endpoint|no.*endpoint candidate/i.test(r)) return '无可用端点';
              if (/no such model|unknown model/i.test(r)) return '模型不存在';
              if (/not found/i.test(r)) return '未找到';
              if (/access denied|forbidden|permission/i.test(r)) return '无权限';
              if (/rate.?limit|too many request/i.test(r)) return '触发频率限制';
              if (/响应延迟/.test(r)) return r;
              return r.length > 60 ? r.slice(0, 57) + '…' : r;
            })();
            addLog(`${s}${lat}  ${d.modelName}${reasonText ? `  —  ${reasonText}` : ''}`, c);
            setTimeout(() => probeLogEndRef.current?.scrollIntoView({ behavior: 'smooth' }), 30);
          } else if (type === 'action') {
            if (d.action === 'disabled') addLog(`  ↳ 已加入站点禁用列表: ${d.modelName}`, 'var(--color-text-muted)');
          } else if (type === 'complete') {
            if (d.unsupported > 0) {
              addLog(`完成：${d.probed} 个模型已探测，${d.unsupported} 个不可用已自动加入禁用列表`, 'var(--color-error, #ef4444)');
              toast.error(`${d.unsupported} 个模型不可用，已自动加入站点禁用列表`);
            } else {
              addLog(`完成：${d.probed} 个模型均可用`, 'var(--color-success, #22c55e)');
              toast.success(`探测完成：${d.probed} 个模型均可用`);
            }
            setTimeout(() => probeLogEndRef.current?.scrollIntoView({ behavior: 'smooth' }), 30);
            // Refresh model lists to reflect probe results
            Promise.all([
              api.getSiteAvailableModels(siteId).then((res: any) => {
                setAvailableModels(Array.isArray(res?.models) ? res.models : []);
              }),
              api.getSiteDisabledModels(siteId).then((res: any) => {
                setDisabledModels(Array.isArray(res?.models) ? res.models : []);
              }),
            ]).catch(() => {}).finally(() => setProbeCompleted(true));
          } else if (type === 'error') {
            addLog(d.message || '探测失败', 'var(--color-error, #ef4444)');
            toast.error(d.message || '探测失败');
            // Refresh model state even on error
            Promise.all([
              api.getSiteAvailableModels(siteId).then((res: any) => {
                setAvailableModels(Array.isArray(res?.models) ? res.models : []);
              }),
              api.getSiteDisabledModels(siteId).then((res: any) => {
                setDisabledModels(Array.isArray(res?.models) ? res.models : []);
              }),
            ]).catch(() => {}).finally(() => setProbeCompleted(true));
          }
        } catch (error) {
          if (!(error instanceof SyntaxError)) console.error('处理站点探测事件失败', error);
        }
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const parts = buf.split('\n\n');
        buf = parts.pop() ?? '';
        for (const part of parts) {
          let eventType = 'message';
          let data = '';
          for (const line of part.split('\n')) {
            if (line.startsWith('event: ')) eventType = line.slice(7).trim();
            else if (line.startsWith('data: ')) data = line.slice(6).trim();
          }
          if (data) handleSseEvent(eventType, data);
        }
      }
    } catch (e: any) {
      if (e?.name === 'AbortError') {
        setProbeLog((prev) => [...prev, { time: new Date().toLocaleTimeString('zh-CN', { hour12: false }), text: '已手动停止', color: 'var(--color-text-muted)' }]);
        return;
      }
      addLog(e?.message || '探测失败', 'var(--color-error, #ef4444)');
      toast.error(e?.message || '探测失败');
    } finally {
      setProbing(false);
      probeAbortRef.current = null;
    }
  };

  const handleSave = async () => {
    if (!editor) return;
    const parsedGlobalWeight = Number(form.globalWeight);
    if (!Number.isFinite(parsedGlobalWeight) || parsedGlobalWeight <= 0) {
      toast.error('全局权重必须是大于 0 的数字');
      return;
    }
    const parsedMaxConcurrency = Number(form.maxConcurrency);
    if (!Number.isSafeInteger(parsedMaxConcurrency) || parsedMaxConcurrency < 0 || parsedMaxConcurrency > 100_000) {
      toast.error('站点最大并发必须是 0 到 100000 的整数，0 表示不限制');
      return;
    }
    const serializedCustomHeaders = serializeSiteCustomHeaders(form.customHeaders);
    if (!serializedCustomHeaders.valid) {
      toast.error(serializedCustomHeaders.error || '自定义请求头格式不正确');
      return;
    }
    const serializedApiEndpoints = serializeSiteApiEndpoints(form.apiEndpoints);
    if (!serializedApiEndpoints.valid) {
      toast.error(serializedApiEndpoints.error || 'API 请求地址格式不正确');
      return;
    }

    // Leave unchanged settings on the server, even if the catalogue is unavailable.
    let checkinPreset: string | undefined;
    if (form.checkinPreset === 'none' && form.checkinPreset !== editedSite?.checkinPreset) {
      checkinPreset = 'none';
    } else if (clearsCheckinPreset) {
      checkinPreset = 'auto';
    } else if (supportsCheckinPresets && (editor.mode === 'add' || form.checkinPreset !== (editedSite?.checkinPreset ?? 'auto'))) {
      checkinPreset = form.checkinPreset;
    }

    const payload = {
      name: form.name.trim(),
      // The server resolves API suffixes against the platform's deployment base.
      url: form.url.trim(),
      ...(showCheckinUrl ? { externalCheckinUrl: form.externalCheckinUrl.trim() } : {}),
      platform: form.platform.trim(),
      ...(checkinPreset !== undefined ? { checkinPreset } : {}),
      initializationPresetId: selectedInitializationPresetId,
      proxyUrl: form.proxyUrl.trim(),
      useSystemProxy: !!form.useSystemProxy,
      apiEndpoints: serializedApiEndpoints.apiEndpoints,
      customHeaders: serializedCustomHeaders.customHeaders,
      preserveOriginalContent: form.preserveOriginalContent,
      customHeadersOverrideRequestHeaders: !!form.customHeadersOverrideRequestHeaders,
      globalWeight: Number(parsedGlobalWeight.toFixed(3)),
      maxConcurrency: parsedMaxConcurrency,
      postRefreshProbeEnabled: probeEnabled,
      postRefreshProbeModel: probeModel.trim(),
      postRefreshProbeScope: probeScope,
      postRefreshProbeLatencyThresholdMs: Math.max(0, parseInt(probeLatencyThreshold, 10) || 0),
    };
    if (!payload.name || !payload.url) {
      toast.error('请填写站点名称和 URL');
      return;
    }

    setSaving(true);
    try {
      const action = buildSiteSaveAction(editor, payload);
      if (action.kind === 'add') {
        const created = await api.addSite(action.payload);
        if (created?.error || !Number.isSafeInteger(created?.id) || created.id <= 0) {
          throw new Error(typeof created?.error === 'string' ? created.error : '创建站点失败，服务端未返回有效站点');
        }
        toast.success(`站点 "${payload.name}" 已添加`);
        if (typeof created?.url === 'string' && created.url.trim() && created.url !== payload.url) {
          toast.info(`已自动规范化主站点 URL 为 ${created.url.trim()}`);
        }
        const createdSiteId = Number(created?.id) || 0;
        if (createdSiteId > 0) {
          const createdPlatform = typeof created?.platform === 'string' && created.platform.trim()
            ? created.platform.trim()
            : payload.platform;
          const target = { platform: createdPlatform, url: created?.url || payload.url };
          if (requiresOAuth(target)) {
            const provider = siteProvider(target);
            closeEditor();
            if (provider) navigate(`/oauth?create=1&provider=${encodeURIComponent(provider)}`);
            else void load();
            return;
          }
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
        const { url, ...updates } = action.payload;
        const updated = await api.updateSite(action.id, siteIdentityUnchanged ? updates : { ...updates, url });
        toast.success(`站点 "${payload.name}" 已更新`);
        if (!siteIdentityUnchanged && typeof updated?.url === 'string' && updated.url.trim() && updated.url !== payload.url) {
          toast.info(`已自动规范化主站点 URL 为 ${updated.url.trim()}`);
        }
      }
      closeEditor();
      await load();
    } catch (e: any) {
      toast.error(e.message || '保存失败');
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
    setForm((prev) => ({
      ...prev,
      customHeaders: removeFormRow(prev.customHeaders, index, emptySiteCustomHeader),
    }));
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
    setForm((prev) => ({
      ...prev,
      apiEndpoints: removeFormRow(prev.apiEndpoints, index, createEmptyApiEndpointRow),
    }));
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
    initializationPresetId?: string | null;
    choice: 'session' | 'apikey';
  }) => {
    const params = buildSiteConnectionSearchParams({
      siteId: input.siteId,
      initializationPresetId: input.initializationPresetId,
    });

    if (input.choice === 'apikey') params.set('segment', 'apikey');
    navigate(`/accounts?${params.toString()}`);
  };

  const handleSiteCreatedChoice = (choice: 'session' | 'apikey' | 'later') => {
    if (!createdSiteForChoice) return;

    if (choice === 'session' || choice === 'apikey') {
      openSiteConnectionFlow({
        siteId: createdSiteForChoice.id,
        initializationPresetId: createdSiteForChoice.initializationPresetId,
        choice,
      });
    }
    // choice === 'later': 不跳转，留在当前页面

    setCreatedSiteForChoice(null);
    closeEditor();
    load();
  };

  const handleDetect = async () => {
    const requestedUrl = form.url.trim();
    const requestedPlatform = form.platform.trim();
    const requestedCheckinPreset = form.checkinPreset;
    const requestedInitializationPresetId = selectedInitializationPresetId;
    const isCurrentDetection = () => latestPrimarySiteUrlRef.current.trim() === requestedUrl
      && latestPlatformRef.current.trim() === requestedPlatform
      && latestInitializationPresetIdRef.current === requestedInitializationPresetId;
    if (!requestedUrl) {
      toast.error('请先输入 URL');
      return;
    }
    const requestedPrimarySiteUrl = analyzePrimarySiteUrl(requestedUrl, {
      preservePath: isNamedCheckinPreset(requestedCheckinPreset),
    });
    setDetecting(true);
    try {
      const result = await api.detectSite(requestedUrl);
      if (!isCurrentDetection()) return;
      if (result?.platform) {
        const detectedPreset = getSiteInitializationPreset(result?.initializationPresetId);
        const normalizeDetectedUrl = latestCheckinPresetRef.current === requestedCheckinPreset
          && !isNamedCheckinPreset(requestedCheckinPreset)
          && (requestedPrimarySiteUrl.action === 'auto_strip_known_api_suffix' || result.supportsCheckinPresets === true)
          && typeof result.url === 'string' && result.url.trim() && result.url.trim() !== requestedUrl;
        setForm((prev) => ({
          ...prev,
          platform: result.platform,
          ...(isAdding && usesManagementKey(result.platform) ? { externalCheckinUrl: '' } : {}),
          url: normalizeDetectedUrl && prev.checkinPreset === requestedCheckinPreset ? result.url.trim() : prev.url,
        }));
        setSelectedInitializationPresetId((current) => {
          if (detectedPreset) return detectedPreset.id;
          const activePreset = getSiteInitializationPreset(current);
          if (activePreset && activePreset.platform !== result.platform) return null;
          return current;
        });
        if (normalizeDetectedUrl) {
          toast.info(`已自动规范化主站点 URL 为 ${result.url.trim()}`);
        }
        toast.success(
          detectedPreset
            ? `检测到平台: ${result.platform}（${detectedPreset.label}）`
            : `检测到平台: ${result.platform}`,
        );
      } else {
        toast.error(result?.error || '无法识别平台类型');
      }
    } catch (e: any) {
      if (!isCurrentDetection()) return;
      toast.error(e.message || '自动检测失败');
    } finally {
      setDetecting(false);
    }
  };

  const handleDelete = async (site: SiteRow) => {
    setDeleteConfirm({ mode: 'single', siteId: site.id, siteName: site.name });
  };

  const handleToggleStatus = async (site: SiteRow) => {
    const nextStatus = site.status === 'disabled' ? 'active' : 'disabled';
    setTogglingSiteId(site.id);
    try {
      await api.updateSite(site.id, { status: nextStatus });
      toast.success(nextStatus === 'disabled' ? `站点 "${site.name}" 已禁用` : `站点 "${site.name}" 已启用`);
      await load();
    } catch (e: any) {
      toast.error(e.message || '切换站点状态失败');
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
      initializationPresetId: detectSiteInitializationPreset(site.url, site.platform)?.id || null,
      choice: 'apikey',
    });
  };

  const handleTogglePin = async (site: SiteRow) => {
    const nextPinned = !site.isPinned;
    setPinningSiteId(site.id);
    try {
      await api.updateSite(site.id, { isPinned: nextPinned });
      toast.success(nextPinned ? `站点 "${site.name}" 已置顶` : `站点 "${site.name}" 已取消置顶`);
      await load();
    } catch (e: any) {
      toast.error(e.message || '切换置顶失败');
    } finally {
      setPinningSiteId(null);
    }
  };

  const handleMoveCustomOrder = async (site: SiteRow, direction: 'up' | 'down') => {
    const updates = buildCustomReorderUpdates(sites, site.id, direction, [...editableSiteIds]);
    if (updates.length === 0) return;

    setOrderingSiteId(site.id);
    try {
      await Promise.all(updates.map((update) => api.updateSite(update.id, { sortOrder: update.sortOrder })));
      await load();
    } catch (e: any) {
      toast.error(e.message || '更新排序失败');
    } finally {
      setOrderingSiteId(null);
    }
  };

  const toggleSiteSelection = (siteId: number, checked: boolean) => {
    if (!editableSiteIds.has(siteId)) return;
    setSelectedSiteIds((current) => (
      checked
        ? Array.from(new Set([...current, siteId]))
        : current.filter((id) => id !== siteId)
    ));
  };

  const selectVisibleSites = (checked: boolean) => {
    setSelectedSiteIds((current) => toggleSelectAllVisible(current, [...editableSiteIds], checked));
  };

  const toggleSiteDetails = (siteId: number) => {
    setExpandedSiteIds((current) => (
      current.includes(siteId)
        ? current.filter((id) => id !== siteId)
        : [...current, siteId]
    ));
  };

  const runBatchAction = async (action: 'enable' | 'disable' | 'delete' | 'enableSystemProxy' | 'disableSystemProxy', skipDeleteConfirm = false) => {
    const ids = selectedSiteIds.filter((id) => editableSiteIds.has(id));
    if (ids.length === 0) return;
    if (action === 'delete' && !skipDeleteConfirm) {
      setDeleteConfirm({ mode: 'batch', count: ids.length });
      return;
    }

    setBatchActionLoading(true);
    try {
      const result = await api.batchUpdateSites({ ids, action }, {}, 'ordinary');
      const successIds = Array.isArray(result?.successIds) ? result.successIds.map((id: unknown) => Number(id)) : [];
      const failedItems = Array.isArray(result?.failedItems) ? result.failedItems : [];
      if (failedItems.length > 0) {
        toast.info(`批量操作完成：成功 ${successIds.length}，失败 ${failedItems.length}`);
      } else {
        toast.success(`批量操作完成：成功 ${successIds.length}`);
      }
      setSelectedSiteIds(failedItems.map((item: any) => Number(item.id)).filter((id: number) => Number.isFinite(id) && id > 0));
      await load();
    } catch (e: any) {
      toast.error(e.message || '批量操作失败');
    } finally {
      setBatchActionLoading(false);
    }
  };

  const confirmDelete = async () => {
    const target = deleteConfirm;
    if (!target) return;

    setDeleteConfirm(null);
    if (target.mode === 'single' && target.siteId) {
      setDeleting(target.siteId);
      try {
        await api.deleteSite(target.siteId, {}, 'ordinary');
        toast.success(`站点 "${target.siteName || target.siteId}" 已删除`);
        await load();
      } catch (e: any) {
        toast.error(e.message || '删除失败');
      } finally {
        setDeleting(null);
      }
      return;
    }

    await runBatchAction('delete', true);
  };

  const handleSiteRowClick = (siteId: number, event: React.MouseEvent<HTMLTableRowElement>) => {
    if (shouldIgnoreRowSelectionClick(event.target)) return;
    const isSelected = selectedSiteIds.includes(siteId);
    toggleSiteSelection(siteId, !isSelected);
  };

  return (
    <div className="animate-fade-in">
      <div className="page-header">
        <h2 className="page-title">{tr('站点管理')}</h2>
        <div className="page-actions sites-page-actions">
          {!isMobile && <EnabledOnlyToggle checked={enabledOnly} onChange={setEnabledOnly} />}
          {isMobile ? (
            <>
              <button
                type="button"
                onClick={() => setShowMobileTools(true)}
                className="btn btn-ghost"
                style={{ border: '1px solid var(--color-border)' }}
              >
                排序与操作
              </button>
              <button
                type="button"
                data-testid="sites-mobile-select-all"
                disabled={editableSiteIds.size === 0}
                onClick={() => selectVisibleSites(!allVisibleSitesSelected)}
                className="btn btn-ghost"
                style={{ border: '1px solid var(--color-border)' }}
              >
                {allVisibleSitesSelected ? '取消全选' : '全选可见项'}
              </button>
            </>
          ) : (
            <div className="sites-sort-select" style={{ minWidth: 156, position: 'relative', zIndex: 20 }}>
              <ModernSelect
                size="sm"
                value={sortMode}
                onChange={(nextValue) => setSortMode(nextValue as SortMode)}
                options={[
                  { value: 'custom', label: '自定义排序' },
                  { value: 'balance-desc', label: '余额高到低' },
                  { value: 'balance-asc', label: '余额低到高' },
                ]}
                placeholder="自定义排序"
              />
            </div>
          )}
          <button onClick={openAdd} className="btn btn-primary">
            {isAdding ? '取消' : '+ 添加站点'}
          </button>
        </div>
      </div>

      <ResponsiveFilterPanel
        isMobile={isMobile}
        mobileOpen={showMobileTools}
        onMobileClose={() => setShowMobileTools(false)}
        mobileTitle="站点排序与操作"
        mobileContent={(
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <EnabledOnlyToggle checked={enabledOnly} onChange={setEnabledOnly} />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>排序方式</div>
              <ModernSelect
                value={sortMode}
                onChange={(nextValue) => setSortMode(nextValue as SortMode)}
                options={[
                  { value: 'custom', label: '自定义排序' },
                  { value: 'balance-desc', label: '余额高到低' },
                  { value: 'balance-asc', label: '余额低到高' },
                ]}
                placeholder="自定义排序"
              />
            </div>
            <button
              type="button"
              disabled={editableSiteIds.size === 0}
              onClick={() => {
                selectVisibleSites(!allVisibleSitesSelected);
                setShowMobileTools(false);
              }}
              className="btn btn-ghost"
              style={{ border: '1px solid var(--color-border)' }}
            >
              {allVisibleSitesSelected ? '取消全选可见项' : '全选可见项'}
            </button>
          </div>
        )}
      />

      {selectedSiteIds.length > 0 && (
        <ResponsiveBatchActionBar
          isMobile={isMobile}
          info={`已选 ${selectedSiteIds.length} 项`}
          desktopStyle={{ marginBottom: 12 }}
        >
          <button
            data-testid="sites-batch-enable-system-proxy"
            onClick={() => runBatchAction('enableSystemProxy')}
            disabled={batchActionLoading}
            className="btn btn-ghost"
            style={{ border: '1px solid var(--color-border)' }}
          >
            批量开启系统代理
          </button>
          <button
            onClick={() => runBatchAction('disableSystemProxy')}
            disabled={batchActionLoading}
            className="btn btn-ghost"
            style={{ border: '1px solid var(--color-border)' }}
          >
            批量关闭系统代理
          </button>
          <button onClick={() => runBatchAction('enable')} disabled={batchActionLoading} className="btn btn-ghost" style={{ border: '1px solid var(--color-border)' }}>
            批量启用
          </button>
          <button onClick={() => runBatchAction('disable')} disabled={batchActionLoading} className="btn btn-ghost" style={{ border: '1px solid var(--color-border)' }}>
            批量禁用
          </button>
          <button onClick={() => runBatchAction('delete')} disabled={batchActionLoading} className="btn btn-link btn-link-danger">
            批量删除
          </button>
        </ResponsiveBatchActionBar>
      )}

      <div className="info-tip" style={{ marginBottom: 12 }}>
        站点权重说明：最终站点倍率 = 站点全局权重 × 设置页中下游 API Key 的站点倍率。它会与路由策略因子（基础权重、价值分、成本、余额、使用频次）共同作用。数值越大，该站点在同优先级下越容易被选中。建议范围 0.5-3，默认 1；长期不建议超过 5。
      </div>

      <DeleteConfirmModal
        open={Boolean(deleteConfirm)}
        onClose={() => setDeleteConfirm(null)}
        onConfirm={confirmDelete}
        title="确认删除站点"
        confirmText="确认删除"
        loading={batchActionLoading || (deleteConfirm?.mode === 'single' && deleting === deleteConfirm.siteId)}
        description={deleteConfirm?.mode === 'single'
          ? <>确定要删除站点 <strong>{deleteConfirm.siteName || `#${deleteConfirm.siteId}`}</strong> 吗？</>
          : <>确定要删除选中的 <strong>{deleteConfirm?.count || 0}</strong> 个站点吗？</>}
      />

      {createdSiteForChoice && (
        <SiteCreatedModal
          siteName={createdSiteForChoice.name}
          platform={createdSiteForChoice.platform}
          initializationPresetId={createdSiteForChoice.initializationPresetId}
          initialSegment={
            getSiteInitializationPreset(createdSiteForChoice.initializationPresetId)?.initialSegment
            || resolveInitialConnectionSegment(createdSiteForChoice.platform)
          }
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
              {isEditing ? '编辑站点' : '添加站点'}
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
              <button onClick={closeEditor} className="btn btn-ghost" style={{ border: '1px solid var(--color-border)' }}>
                取消
              </button>
              <button
                onClick={handleSave}
                disabled={saving || !form.name.trim() || !form.url.trim()}
                className="btn btn-primary"
              >
                {saving ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> 保存中...</> : (isEditing ? '保存修改' : '保存站点')}
              </button>
            </>
          )}
        >
          <ResponsiveFormGrid>
            <input
              placeholder="站点名称"
              value={form.name}
              onChange={(e) => setForm((prev) => ({ ...prev, name: e.target.value }))}
              style={formInputStyle}
            />
            <div style={{ display: 'flex', gap: 8, flexDirection: isMobile ? 'column' : 'row' }}>
              <input
                data-testid="site-primary-url-input"
                placeholder="准确主站点 URL（面板/登录/签到地址，如 https://nih.cc）"
                value={form.url}
                onChange={(e) => setForm((prev) => ({ ...prev, url: e.target.value, urlAutoFilled: false }))}
                onBlur={() => {
                  if (form.url.trim() && !form.platform.trim()) {
                    handleDetect();
                  }
                }}
                style={{ ...formInputStyle, flex: 1 }}
              />
              <button
                onClick={handleDetect}
                disabled={detecting || !form.url.trim()}
                className="btn btn-ghost"
                style={{ padding: '10px 14px', minWidth: 96, border: '1px solid var(--color-border)' }}
              >
                {detecting ? <><span className="spinner spinner-sm" /> 检测中</> : '自动检测'}
              </button>
            </div>
            <div
              style={{
                border: `1px solid ${form.platform.trim() ? 'color-mix(in srgb, var(--color-primary) 28%, var(--color-border))' : 'var(--color-border)'}`,
                borderRadius: 'var(--radius-sm)',
                background: 'var(--color-bg)',
                boxShadow: form.platform.trim() ? '0 0 0 2px color-mix(in srgb, var(--color-primary) 10%, transparent)' : 'none',
                transition: 'border-color 0.2s ease, box-shadow 0.2s ease',
              }}
            >
              <ModernSelect
                data-testid="site-platform-select"
                value={platformSelectValue}
                onChange={(value) => {
                  const isPreset = value.startsWith('preset:');
                  const preset = isPreset ? getSiteInitializationPreset(value.slice('preset:'.length)) : null;
                  if (isPreset && !preset) return;
                  setSelectedInitializationPresetId(preset?.id ?? null);
                  setForm((prev) => ({
                    ...prev,
                    ...sitePlatformFields(prev, preset?.platform ?? value, isAdding, preset?.defaultUrl),
                  }));
                }}
                options={platformOptions}
                placeholder="平台类型（可自动检测）"
              />
            </div>
            {showCheckinUrl && <input
              placeholder="外部签到/福利站点 URL（可选）"
              value={form.externalCheckinUrl}
              onChange={(e) => setForm((prev) => ({ ...prev, externalCheckinUrl: e.target.value }))}
              style={formInputStyle}
            />}
          </ResponsiveFormGrid>
          {supportsCheckinPresets ? (
            <div style={{ display: 'grid', gap: 6 }}>
              <label htmlFor="site-checkin-preset" style={{ fontSize: 13, fontWeight: 600 }}>
                签到预设
              </label>
              <ModernSelect
                id="site-checkin-preset"
                aria-label="签到预设"
                aria-describedby="site-checkin-preset-help"
                value={form.checkinPreset}
                onChange={(checkinPreset) => setForm((prev) => ({ ...prev, checkinPreset }))}
                options={[
                  { value: 'auto', label: '自动检测' },
                  { value: 'none', label: '不签到' },
                  ...checkinPresets.map(({ id, label, automationMode, rewardKind }) => ({
                    value: id,
                    label,
                    description: `${CHECKIN_AUTOMATION_MODE_LABELS.get(automationMode) ?? '未知模式'} · ${CHECKIN_REWARD_KIND_LABELS.get(rewardKind) ?? rewardKind}`,
                  })),
                  ...(hasNamedCheckinPreset && !checkinPresets.some(({ id }) => id === form.checkinPreset)
                    ? [{ value: form.checkinPreset, label: `${form.checkinPreset}（当前值）`, disabled: true }] : []),
                ]}
              />
              <div id="site-checkin-preset-help" style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
                自动检测仅查询已验证的签到状态接口；手动选择的预设优先于检测结果。
                {checkinCatalogue.status !== 'ready' && (
                  <div role="status">
                    {checkinCatalogue.status === 'loading' ? '正在加载签到预设…' : '签到预设加载失败。重新打开表单可重试。'}
                  </div>
                )}
              </div>
              {editedSite && (
                <CheckinDetectionPanel
                  key={`${editedSite.id}:${editedSite.url}:${editedSite.platform}`}
                  siteId={editedSite.id}
                  detection={editedSite.checkinDetection}
                  presets={checkinPresets}
                  disabled={!siteIdentityUnchanged || editedSite.status === 'disabled'}
                  onDetected={(checkinDetection) => setSites((rows) => rows.map((row) => row.id === editedSite.id && row.url === editedSite.url && row.platform === editedSite.platform && row.status === editedSite.status
                    ? { ...row, checkinDetection } : row))}
                />
              )}
            </div>
          ) : clearsCheckinPreset ? (
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
              保存为其他平台后，将清除所选的签到预设。
            </div>
          ) : null}
          {activeInitializationPreset && (
            <div className="alert alert-info animate-scale-in">
              <div className="alert-title">已应用官方预设 · {activeInitializationPreset.label}</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                <div>{activeInitializationPreset.description}</div>
                {form.url.trim() === activeInitializationPreset.defaultUrl && (
                  <div>当前已自动填入官方地址；如需走自建网关，也可以直接改 URL。</div>
                )}
                {activeInitializationPreset.recommendedModels.length > 0 && <div>推荐模型：{activeInitializationPreset.recommendedModels.join(' / ')}</div>}
              </div>
            </div>
          )}
          {!managed && <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
            请填写准确的主站点 URL。这里填写主站点/面板/登录地址，用于登录、签到、面板接口和系统访问令牌管理；不要把 OpenAI/Gemini 请求路径直接填到主站点 URL；如果 API 请求地址和主站点不同，请在下面的 API 请求地址池里填写。
          </div>}
          {!managed && !siteIdentityUnchanged && !(hasVersionPath && supportsCheckinPresets && hasNamedCheckinPreset)
            && primarySiteUrlAnalysis.action === 'auto_strip_known_api_suffix' ? (
            <div className="alert alert-info animate-scale-in">
              <div className="alert-title">检测到常见 API 路径后缀</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                {supportsCheckinPresets && hasVersionPath ? (
                  <> 保存时会移除未验证的 API 版本后缀。如果这是实际的部署路径，平台检测或选择具体的签到预设可保留此前缀。</>
                ) : '保存时会移除 API 路径后缀。'}
                请将 API 请求地址填到下方的 API 请求地址池。
              </div>
            </div>
          ) : null}
          {!managed && primarySiteUrlAnalysis.action === 'preserve_api_path' && primarySiteUrlAnalysis.persistedUrl ? (
            <div className="alert alert-warning animate-scale-in">
              <div className="alert-title">请确认主站点 URL</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                当前 URL 含 /api 路径。请确认这就是准确的主站点 URL；如果这是 API 请求地址，请填到下方的 API 请求地址池。
              </div>
            </div>
          ) : null}
          {!managed && primarySiteUrlAnalysis.action === 'preserve_unknown_path' && primarySiteUrlAnalysis.persistedUrl ? (
            <div className="alert alert-warning animate-scale-in">
              <div className="alert-title">请确认主站点 URL</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
                当前 URL 含额外路径。请确认这就是准确的主站点 URL；如果这是 API 请求地址，请填到下方的 API 请求地址池。
              </div>
            </div>
          ) : null}
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              padding: 12,
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              background: 'color-mix(in srgb, var(--color-bg-card) 82%, transparent)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>
                API 请求地址池
              </div>
              <button
                type="button"
                onClick={addApiEndpointRow}
                className="btn btn-ghost"
                style={{ border: '1px solid var(--color-border)' }}
              >
                + 添加 API 地址
              </button>
            </div>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>
              这里只用于 `/v1/*`、模型发现和 API Key 验证。不填时默认跟随主站点 URL；多条地址会按列表顺序参与轮询，禁用的地址不会参与调度。
            </div>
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
                  background: 'var(--color-bg)',
                }}
              >
                <div style={{ display: 'flex', gap: 8, flexDirection: isMobile ? 'column' : 'row', alignItems: isMobile ? 'stretch' : 'center' }}>
                  <input
                    placeholder="API 请求地址（如 https://api.nih.cc）"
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
                    启用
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
                      className="btn btn-link"
                    >
                      上移
                    </button>
                    <button
                      type="button"
                      onClick={() => moveApiEndpointRow(index, 'down')}
                      disabled={index >= form.apiEndpoints.length - 1}
                      className="btn btn-link"
                    >
                      下移
                    </button>
                    <button
                      type="button"
                      onClick={() => removeApiEndpointRow(index)}
                      className="btn btn-link btn-link-danger"
                    >
                      删除
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
          <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10, fontSize: 13 }}>
            <input
              type="checkbox"
              checked={form.preserveOriginalContent}
              onChange={(event) => setForm((prev) => ({ ...prev, preserveOriginalContent: event.target.checked }))}
            />
            <span>
              <span className="field-label">同协议时保留原始内容</span>
              <span className="help-text" style={{ display: 'block' }}>仅普通 API Key 且上下游协议相同时生效，目前只保留请求。模型映射只改模型名。命中改写规则或需要兼容处理时自动按原方式转发。原样转发不补用量参数，可能缺少用量和费用</span>
            </span>
          </label>
          <div
            style={{
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              padding: 12,
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              background: 'color-mix(in srgb, var(--color-bg-card) 82%, transparent)',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <div style={{ fontSize: 13, fontWeight: 600 }}>
                站点自定义请求头
              </div>
              <button
                type="button"
                onClick={addCustomHeaderRow}
                className="btn btn-ghost"
                style={{ border: '1px solid var(--color-border)' }}
              >
                + 添加请求头
              </button>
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
                  placeholder="Header 名称"
                  value={header.key}
                  onChange={(e) => updateCustomHeaderRow(index, 'key', e.target.value)}
                  style={{ ...formInputStyle, flex: 1, fontFamily: 'var(--font-mono)' }}
                />
                <input
                  placeholder="Header 值"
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
                  删除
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
              background: 'var(--color-bg)',
              color: 'var(--color-text-primary)',
              fontSize: 13,
            }}>
              <input
                type="checkbox"
                checked={form.customHeadersOverrideRequestHeaders}
                onChange={(e) => setForm((prev) => ({
                  ...prev,
                  customHeadersOverrideRequestHeaders: e.target.checked,
                }))}
                style={{ marginTop: 2 }}
              />
              <span style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                <span>允许站点自定义请求头覆盖同名出站请求头</span>
                <span style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.5 }}>
                  {form.customHeadersOverrideRequestHeaders
                    ? '站点自定义请求头将覆盖同名出站请求头，适合强制覆盖 User-Agent、Version 等客户端特征。'
                    : '关闭时请求本身显式传入的请求头优先级更高。'}
                </span>
              </span>
            </label>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>
              按 key/value 逐条填写。整行留空会自动忽略；同名请求头不允许重复。
            </div>
            {isEditing && (
              <div style={{ marginTop: 16, padding: '14px', border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', background: 'var(--color-bg)' }}>
                <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>禁用模型管理</div>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 10 }}>
                  在此站点禁用指定模型后，路由重建时将不为该站点的这些模型创建通道。勾选表示禁用该模型。
                </div>
                {disabledModelsLoading ? (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--color-text-muted)' }}>
                    <span className="spinner spinner-sm" /> 加载中...
                  </div>
                ) : (
                  <>
                    {/* Search and brand group controls */}
                    {brandGroups.length > 0 ? (
                      <div style={{ marginBottom: 10 }}>
                        <input
                          placeholder="搜索模型名称..."
                          value={disabledModelSearch}
                          onChange={(e) => setDisabledModelSearch(e.target.value)}
                          style={{
                            width: '100%', padding: '6px 10px', border: '1px solid var(--color-border)',
                            borderRadius: 'var(--radius-sm)', fontSize: 12,
                            background: 'var(--color-bg)', color: 'var(--color-text-primary)', marginBottom: 8,
                          }}
                        />
                        {/* Brand group quick actions */}
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, marginBottom: 8 }}>
                          <span style={{ fontSize: 11, color: 'var(--color-text-muted)', lineHeight: '24px' }}>按品牌全选：</span>
                          {brandGroups.map(([brandName, models]) => {
                            const allDisabled = models.every((m) => disabledModelSet.has(m));
                            return (
                              <button
                                key={brandName}
                                type="button"
                                onClick={() => {
                                  if (allDisabled) {
                                    const removeSet = new Set(models);
                                    setDisabledModels((prev) => prev.filter((m) => !removeSet.has(m)));
                                  } else {
                                    setDisabledModels((prev) => Array.from(new Set([...prev, ...models])));
                                  }
                                }}
                                className={`badge ${allDisabled ? 'badge-warning' : 'badge-muted'}`}
                                style={{ fontSize: 10, cursor: 'pointer', border: 'none', padding: '3px 8px' }}
                                data-tooltip={allDisabled ? `取消禁用全部 ${brandName} 模型 (${models.length})` : `禁用全部 ${brandName} 模型 (${models.length})`}
                              >
                                {brandName} ({models.length})
                              </button>
                            );
                          })}
                        </div>
                        {/* Checkbox list */}
                        <div style={{ maxHeight: 280, overflowY: 'auto', border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', padding: '4px 0' }}>
                          {filteredBrandGroups.length === 0 ? (
                            <div style={{ padding: '8px 12px', fontSize: 12, color: 'var(--color-text-muted)' }}>无匹配模型</div>
                          ) : filteredBrandGroups.map(([brandName, models]) => (
                            <div key={brandName}>
                              <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-secondary)', padding: '4px 12px', background: 'var(--color-bg)', borderBottom: '1px solid var(--color-border-light)' }}>
                                {brandName} ({models.length})
                              </div>
                              {models.map((model) => {
                                const isDisabled = disabledModelSet.has(model);
                                return (
                                  <label
                                    key={model}
                                    style={{
                                      display: 'flex', alignItems: 'center', gap: 8, padding: '3px 12px',
                                      fontSize: 12, cursor: 'pointer', lineHeight: 1.6,
                                      background: isDisabled ? 'color-mix(in srgb, var(--color-warning) 8%, transparent)' : 'transparent',
                                    }}
                                  >
                                    <input
                                      type="checkbox"
                                      checked={isDisabled}
                                      onChange={(e) => {
                                        if (e.target.checked) {
                                          setDisabledModels((prev) => Array.from(new Set([...prev, model])));
                                        } else {
                                          setDisabledModels((prev) => prev.filter((m) => m !== model));
                                        }
                                      }}
                                    />
                                    <span style={{ color: isDisabled ? 'var(--color-warning)' : 'var(--color-text-primary)' }}>
                                      {model}
                                    </span>
                                  </label>
                                );
                              })}
                            </div>
                          ))}
                        </div>
                      </div>
                    ) : (
                      <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 10 }}>
                        暂无已发现模型，仍可手动添加需要屏蔽的模型名。
                      </div>
                    )}

                    <div style={{ display: 'flex', gap: 8, marginTop: 10, marginBottom: 10 }}>
                      <input
                        placeholder="输入模型名称，如 gpt-4o"
                        value={disabledModelInput}
                        onChange={(e) => setDisabledModelInput(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter') {
                            e.preventDefault();
                            handleAddDisabledModel();
                          }
                        }}
                        style={{
                          flex: 1, padding: '8px 12px', border: '1px solid var(--color-border)',
                          borderRadius: 'var(--radius-sm)', fontSize: 12,
                          background: 'var(--color-bg)', color: 'var(--color-text-primary)',
                        }}
                      />
                      <button
                        onClick={handleAddDisabledModel}
                        className="btn btn-ghost"
                        style={{ padding: '8px 14px', fontSize: 12, border: '1px solid var(--color-border)' }}
                      >
                        添加模型
                      </button>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginTop: 10 }}>
                      <button
                        onClick={handleSaveDisabledModels}
                        disabled={disabledModelsSaving}
                        className="btn btn-primary"
                        style={{ fontSize: 12, padding: '6px 16px' }}
                      >
                        {disabledModelsSaving ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> 保存中...</> : '保存禁用列表'}
                      </button>
                      <span style={{ fontSize: 11, color: 'var(--color-text-muted)' }}>
                        已禁用 {disabledModels.length} 个模型
                      </span>
                    </div>
                  </>
                )}
              </div>
            )}
          </div>

          {isEditing && (
            <div style={{ marginTop: 16, padding: '14px', border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', background: 'var(--color-bg)' }}>
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>刷新后自动测试请求</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 10 }}>
                开启后，每次自动获取模型列表成功后，会对指定模型发送一次真实测试请求。若判定不可用，自动加入站点禁用列表并重建路由。
              </div>
              <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 10, cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={probeEnabled}
                  onChange={(e) => setProbeEnabled(e.target.checked)}
                  style={{ width: 15, height: 15, marginTop: 2, flexShrink: 0 }}
                />
                <span style={{ fontSize: 13, color: 'var(--color-text-secondary)' }}>开启刷新后自动探测</span>
              </label>
              <div style={{ display: 'flex', gap: 8, marginBottom: 10, flexWrap: 'wrap', opacity: probeEnabled ? 1 : 0.5 }}>
                {([['single', '指定模型'] , ['all', '全部模型']] as const).map(([val, label]) => (
                  <label
                    key={val}
                    style={{
                      display: 'flex', alignItems: 'center', gap: 6,
                      cursor: probeEnabled ? 'pointer' : 'default',
                      padding: '5px 12px', borderRadius: 'var(--radius-sm)', fontSize: 12,
                      border: `1px solid ${probeScope === val ? 'var(--color-primary)' : 'var(--color-border-light)'}`,
                      background: probeScope === val ? 'color-mix(in srgb, var(--color-primary) 8%, transparent)' : 'transparent',
                      userSelect: 'none',
                    }}
                  >
                    <input
                      type="radio"
                      name="siteProbeScope"
                      value={val}
                      checked={probeScope === val}
                      onChange={() => setProbeScope(val)}
                      disabled={!probeEnabled}
                      style={{ accentColor: 'var(--color-primary)', width: 13, height: 13 }}
                    />
                    {label}
                  </label>
                ))}
              </div>
              {probeScope === 'single' && (
                <input
                  type="text"
                  placeholder="探测模型名（留空则自动取第一个发现的模型）"
                  value={probeModel}
                  onChange={(e) => setProbeModel(e.target.value)}
                  disabled={!probeEnabled}
                  style={{
                    width: '100%', padding: '6px 10px', border: '1px solid var(--color-border)',
                    borderRadius: 'var(--radius-sm)', fontSize: 12,
                    background: 'var(--color-bg)', color: 'var(--color-text-primary)',
                    marginBottom: 10, opacity: probeEnabled ? 1 : 0.5,
                    fontFamily: 'var(--font-mono)',
                  }}
                />
              )}
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
                <span style={{ fontSize: 12, color: 'var(--color-text-secondary)', whiteSpace: 'nowrap' }}>延迟阈值</span>
                <input
                  type="number"
                  min="0"
                  step="500"
                  placeholder="0"
                  value={probeLatencyThreshold}
                  onChange={(e) => setProbeLatencyThreshold(e.target.value)}
                  style={{
                    width: 90, padding: '5px 8px', border: '1px solid var(--color-border)',
                    borderRadius: 'var(--radius-sm)', fontSize: 12,
                    background: 'var(--color-bg)', color: 'var(--color-text-primary)',
                  }}
                />
                <span style={{ fontSize: 11, color: 'var(--color-text-muted)' }}>ms（响应超过该时间则自动禁用，0=不限）</span>
              </div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                <button
                  onClick={() => void handleSaveProbeSettings()}
                  disabled={probeSaving || probing}
                  className="btn btn-ghost"
                  style={{ fontSize: 12, padding: '6px 16px', border: '1px solid var(--color-border)' }}
                >
                  {probeSaving ? <><span className="spinner spinner-sm" /> 保存中...</> : '保存探测设置'}
                </button>
                <button
                  onClick={() => void handleProbeNow()}
                  disabled={probing || probeSaving}
                  className="btn btn-primary"
                  style={{ fontSize: 12, padding: '6px 16px' }}
                >
                  {probing ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> 探测中...</> : '立即探测'}
                </button>
                {probing && (
                  <button
                    onClick={() => { probeAbortRef.current?.abort(); }}
                    className="btn btn-ghost"
                    style={{ fontSize: 12, padding: '6px 16px', border: '1px solid var(--color-error, #ef4444)', color: 'var(--color-error, #ef4444)' }}
                  >
                    停止
                  </button>
                )}
                <span style={{ fontSize: 11, color: 'var(--color-text-muted)' }}>
                  {probeEnabled ? '实际探测超时复用「批量测活超时」设置' : '当前已关闭'}
                </span>
              </div>
              {probeLog.length > 0 && (
                <div style={{
                  marginTop: 10, padding: '8px 10px',
                  background: 'var(--color-bg)', border: '1px solid var(--color-border-light)',
                  borderRadius: 'var(--radius-sm)', fontSize: 11,
                  fontFamily: 'var(--font-mono)', maxHeight: 200, overflowY: 'auto',
                  lineHeight: 1.8,
                }}>
                  {probeLog.map((entry, i) => (
                    <div key={i} style={{ color: entry.color || 'var(--color-text-secondary)' }}>
                      <span style={{ color: 'var(--color-text-muted)', marginRight: 8 }}>{entry.time}</span>
                      {entry.text}
                    </div>
                  ))}
                  <div ref={probeLogEndRef} />
                </div>
              )}
              {probeCompleted && brandGroups.length > 0 && (
                <div style={{ marginTop: 10 }}>
                  <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6, color: 'var(--color-text-secondary)' }}>
                    探测后模型状态
                    <span style={{ fontWeight: 400, marginLeft: 6, color: 'var(--color-text-muted)' }}>
                      — 可用 {availableModels.filter((m) => !disabledModelSet.has(m)).length} 个，已禁用 {disabledModels.length} 个
                    </span>
                  </div>
                  <div style={{ maxHeight: 200, overflowY: 'auto', border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', padding: '4px 0' }}>
                    {brandGroups.map(([brandName, models]) => (
                      <div key={brandName}>
                        <div style={{ fontSize: 11, fontWeight: 600, color: 'var(--color-text-secondary)', padding: '4px 12px', background: 'var(--color-bg)', borderBottom: '1px solid var(--color-border-light)' }}>
                          {brandName} ({models.length})
                        </div>
                        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, padding: '6px 12px' }}>
                          {models.map((model) => {
                            const isDisabled = disabledModelSet.has(model);
                            return (
                              <span
                                key={model}
                                style={{
                                  fontSize: 11, padding: '2px 7px', borderRadius: 10,
                                  fontFamily: 'var(--font-mono)',
                                  background: isDisabled
                                    ? 'color-mix(in srgb, var(--color-error, #ef4444) 12%, transparent)'
                                    : 'color-mix(in srgb, var(--color-success, #22c55e) 12%, transparent)',
                                  color: isDisabled ? 'var(--color-error, #ef4444)' : 'var(--color-success, #22c55e)',
                                  border: `1px solid ${isDisabled ? 'color-mix(in srgb, var(--color-error, #ef4444) 30%, transparent)' : 'color-mix(in srgb, var(--color-success, #22c55e) 30%, transparent)'}`,
                                }}
                              >
                                {model}
                              </span>
                            );
                          })}
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          <ResponsiveFormGrid>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <input
                placeholder="站点代理（可选，如 http://127.0.0.1:7890 或 socks5://127.0.0.1:1080）"
                value={form.proxyUrl}
                onChange={(e) => setForm((prev) => ({ ...prev, proxyUrl: e.target.value }))}
                style={formInputStyle}
              />
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                这里只是 HTTP/SOCKS 代理地址，不是上游 API 请求地址。填写后优先使用站点代理；留空则使用系统代理或直连(取决于设置开关状态)。
              </div>
            </div>
            <label style={{
              display: 'flex',
              alignItems: 'center',
              gap: 10,
              padding: '10px 14px',
              border: '1px solid var(--color-border)',
              borderRadius: 'var(--radius-sm)',
              fontSize: 13,
              background: 'var(--color-bg)',
              color: 'var(--color-text-primary)',
            }}>
              <input
                type="checkbox"
                checked={form.useSystemProxy}
                onChange={(e) => setForm((prev) => ({ ...prev, useSystemProxy: e.target.checked }))}
              />
              使用系统代理
            </label>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <input
                placeholder="站点全局权重（默认 1）"
                value={form.globalWeight}
                onChange={(e) => setForm((prev) => ({ ...prev, globalWeight: e.target.value }))}
                style={formInputStyle}
              />
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                越大越容易被路由选中。建议 0.5-3，默认 1。
              </div>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              <input
                type="number"
                min={0}
                max={100000}
                step={1}
                placeholder="站点最大并发（0-100000，0 表示不限制）"
                value={form.maxConcurrency}
                onChange={(e) => setForm((prev) => ({ ...prev, maxConcurrency: e.target.value }))}
                style={formInputStyle}
              />
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                同一站点的请求会共享该上限，超过后按并发等待时间排队。
              </div>
            </div>
          </ResponsiveFormGrid>
        </CenteredModal>
      )}

      <div className="card" style={{ overflowX: 'auto' }}>
        {sortedSites.length > 0 ? (
          isMobile ? (
            <div className="mobile-card-list">
              {sortedSites.map((site) => {
                const isExpanded = expandedSiteIds.includes(site.id);
                return (
                  <MobileCard
                    key={site.id}
                    title={(
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                        <span>{ordinarySiteName(site) || '-'}</span>
                        {!!site.oauthAccountCount && <small>{tr('共享站点，仅可单独管理连接')}</small>}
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
                    headerActions={(
                      <input
                        type="checkbox"
                        aria-label={formatMessage('选择站点 {0}', { 0: ordinarySiteName(site) || site.id })}
                        disabled={!editableSiteIds.has(site.id)}
                        checked={selectedSiteIds.includes(site.id)}
                        onChange={(event) => toggleSiteSelection(site.id, event.target.checked)}
                      />
                    )}
                    footerActions={(
                      <>
                        <button
                          type="button"
                          onClick={() => toggleSiteDetails(site.id)}
                          className="btn btn-link"
                        >
                          {isExpanded ? '收起' : '详情'}
                        </button>
                        <button
                          onClick={() => handleOpenSiteApiKey(site)}
                          className="btn btn-link btn-link-primary"
                        >
                          添加 Key
                        </button>
                        <button
                          onClick={() => openEdit(site)}
                          disabled={!editableSiteIds.has(site.id)}
                          className="btn btn-link btn-link-primary"
                        >
                          编辑
                        </button>
                        <button
                          onClick={() => handleToggleStatus(site)}
                          disabled={!editableSiteIds.has(site.id) || togglingSiteId === site.id}
                          className={`btn btn-link ${site.status === 'disabled' ? 'btn-link-primary' : 'btn-link-warning'}`}
                        >
                          {togglingSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.status === 'disabled' ? '启用' : '禁用')}
                        </button>
                      </>
                    )}
                  >
                    <MobileField
                      label="状态"
                      value={(
                        <span className={`badge ${site.status === 'disabled' ? 'badge-muted' : 'badge-success'}`} style={{ fontSize: 11 }}>
                          {site.status === 'disabled' ? '禁用' : '启用'}
                        </span>
                      )}
                    />
                    <MobileField
                      label="平台"
                      value={(
                        <span className={`badge ${platformColors[site.platform || ''] || 'badge-muted'}`} style={{ fontSize: 11 }}>
                          {site.platform || '-'}
                        </span>
                      )}
                    />
                    <MobileField
                      label="余额"
                      value={(
                        <SiteBalanceDisplay
                          balance={site.totalBalance}
                          summary={site.subscriptionSummary}
                          align="end"
                        />
                      )}
                    />
                    <MobileField label="权重" value={(site.globalWeight || 1).toFixed(2)} />
                    <MobileField
                      label="最大并发"
                      value={site.maxConcurrency && site.maxConcurrency > 0 ? String(site.maxConcurrency) : '不限制'}
                    />
                    {isExpanded ? (
                      <div className="mobile-card-extra">
                        <MobileField
                          label="主站点 URL"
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
                        <MobileField
                          label="API 请求地址"
                          stacked
                          value={(
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                              <span>{buildSiteApiEndpointSummary(site)}</span>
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
                                  {endpoint.enabled === false ? '（已禁用）' : ''}
                                </span>
                              ))}
                            </div>
                          )}
                        />
                        <MobileField
                          label="系统代理"
                          value={(
                            <span className={`badge ${site.useSystemProxy ? 'badge-info' : 'badge-muted'}`} style={{ fontSize: 11 }}>
                              {site.useSystemProxy ? '已开启' : '未开启'}
                            </span>
                          )}
                        />
                        <MobileField
                          label="外部签到站URL"
                          value={site.externalCheckinUrl ? (
                            <a
                              href={site.externalCheckinUrl}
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
                              {site.externalCheckinUrl}
                            </a>
                          ) : '-'}
                        />
                        <MobileField
                          label="自定义头"
                          value={hasConfiguredCustomHeaders(site.customHeaders) ? '已配置' : '-'}
                        />
                        <MobileField
                          label="创建时间"
                          value={formatDateTimeLocal(site.createdAt)}
                        />
                        <div className="mobile-card-actions">
                          <button
                            onClick={() => handleTogglePin(site)}
                            disabled={!editableSiteIds.has(site.id) || pinningSiteId === site.id}
                            className={`btn btn-link ${site.isPinned ? 'btn-link-warning' : 'btn-link-primary'}`}
                          >
                            {pinningSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.isPinned ? '取消置顶' : '置顶')}
                          </button>
                          {sortMode === 'custom' && (
                            <>
                              <button
                                onClick={() => handleMoveCustomOrder(site, 'up')}
                                disabled={!editableSiteIds.has(site.id) || orderingSiteId === site.id}
                                className="btn btn-link"
                              >
                                ↑ 上移
                              </button>
                              <button
                                onClick={() => handleMoveCustomOrder(site, 'down')}
                                disabled={!editableSiteIds.has(site.id) || orderingSiteId === site.id}
                                className="btn btn-link"
                              >
                                ↓ 下移
                              </button>
                            </>
                          )}
                          <button
                            onClick={() => handleDelete(site)}
                            disabled={!editableSiteIds.has(site.id) || deleting === site.id}
                            className="btn btn-link btn-link-danger"
                          >
                            {deleting === site.id ? <span className="spinner spinner-sm" /> : null}
                            删除
                          </button>
                        </div>
                      </div>
                    ) : null}
                  </MobileCard>
                );
              })}
            </div>
          ) : (
            <table className="data-table sites-table">
              <thead>
                <tr>
                  <th style={{ width: 44 }}>
                    <input
                      type="checkbox"
                      aria-label={tr('全选可见项')}
                      disabled={editableSiteIds.size === 0}
                      checked={allVisibleSitesSelected}
                      onChange={(e) => selectVisibleSites(e.target.checked)}
                    />
                  </th>
                  <th>名称</th>
                  <th>外部签到站URL</th>
                  <th>总余额</th>
                  <th>状态</th>
                  <th>系统代理</th>
                  <th>权重</th>
                  <th>最大并发</th>
                  <th>平台</th>
                  <th>创建时间</th>
                  <th className="sites-actions-col" style={{ textAlign: 'right' }}>操作</th>
                </tr>
              </thead>
              <tbody>
                {sortedSites.map((site, i) => (
                  <tr
                    key={site.id}
                    data-testid={`site-row-${site.id}`}
                    ref={(node) => {
                      if (node) rowRefs.current.set(site.id, node);
                      else rowRefs.current.delete(site.id);
                    }}
                    onClick={(event) => handleSiteRowClick(site.id, event)}
                    className={`animate-slide-up stagger-${Math.min(i + 1, 5)} ${editableSiteIds.has(site.id) ? 'row-selectable' : ''} ${selectedSiteIds.includes(site.id) ? 'row-selected' : ''} ${highlightSiteId === site.id ? 'row-focus-highlight' : ''}`.trim()}
                  >
                    <td>
                      <input
                        data-testid={`site-select-${site.id}`}
                        type="checkbox"
                        aria-label={formatMessage('选择站点 {0}', { 0: ordinarySiteName(site) || site.id })}
                        disabled={!editableSiteIds.has(site.id)}
                        checked={selectedSiteIds.includes(site.id)}
                        onChange={(e) => toggleSiteSelection(site.id, e.target.checked)}
                      />
                    </td>
                    <td style={{ fontWeight: 600 }}>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, alignItems: 'flex-start' }}>
                        <a
                          href={site.url}
                          target="_blank"
                          rel="noopener noreferrer"
                          style={{
                            color: 'var(--color-text-primary)',
                            textDecoration: 'underline',
                          }}
                        >
                          {ordinarySiteName(site)}
                        </a>
                        {!!site.oauthAccountCount && <small>{tr('共享站点，仅可单独管理连接')}</small>}
                        {hasConfiguredCustomHeaders(site.customHeaders) ? (
                          <span className="badge badge-info" style={{ fontSize: 11 }}>
                            自定义头
                          </span>
                        ) : null}
                        <span className={`badge ${getConfiguredSiteApiEndpoints(site).length > 0 ? 'badge-warning' : 'badge-muted'}`} style={{ fontSize: 11 }}>
                          API 地址: {buildSiteApiEndpointSummary(site)}
                        </span>
                      </div>
                    </td>
                    <td className="sites-url-cell" style={{ maxWidth: 300 }}>
                      {site.externalCheckinUrl ? (
                        <a
                          href={site.externalCheckinUrl}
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
                          {site.externalCheckinUrl}
                        </a>
                      ) : null}
                    </td>
                    <td className="site-balance-cell">
                      <SiteBalanceDisplay
                        balance={site.totalBalance}
                        summary={site.subscriptionSummary}
                      />
                    </td>
                    <td>
                      <span className={`badge ${site.status === 'disabled' ? 'badge-muted' : 'badge-success'}`} style={{ fontSize: 11 }}>
                        {site.status === 'disabled' ? '禁用' : '启用'}
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${site.useSystemProxy ? 'badge-info' : 'badge-muted'}`} style={{ fontSize: 11 }}>
                        {site.useSystemProxy ? '已开启' : '未开启'}
                      </span>
                    </td>
                    <td style={{ fontVariantNumeric: 'tabular-nums', fontWeight: 600 }}>
                      {(site.globalWeight || 1).toFixed(2)}
                    </td>
                    <td style={{ fontVariantNumeric: 'tabular-nums' }}>
                      {site.maxConcurrency && site.maxConcurrency > 0 ? site.maxConcurrency : '不限制'}
                    </td>
                    <td>
                      <a
                        href={site.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ textDecoration: 'none' }}
                      >
                        <span className={`badge ${platformColors[site.platform || ''] || 'badge-muted'}`}>
                          {site.platform || '-'}
                        </span>
                      </a>
                    </td>
                    <td style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                      <a
                        href={site.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        style={{ color: 'var(--color-text-muted)', textDecoration: 'underline' }}
                      >
                        {formatDateTimeLocal(site.createdAt)}
                      </a>
                    </td>
                    <td className="sites-actions-cell" style={{ textAlign: 'right' }}>
                      <div className="sites-row-actions">
                        <button
                          onClick={() => handleTogglePin(site)}
                          disabled={!editableSiteIds.has(site.id) || pinningSiteId === site.id}
                          className={`btn btn-link ${site.isPinned ? 'btn-link-warning' : 'btn-link-primary'}`}
                        >
                          {pinningSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.isPinned ? '取消置顶' : '置顶')}
                        </button>
                        {sortMode === 'custom' && (
                          <>
                            <button
                              onClick={() => handleMoveCustomOrder(site, 'up')}
                              disabled={!editableSiteIds.has(site.id) || orderingSiteId === site.id}
                              className="btn btn-link"
                            >
                              ↑
                            </button>
                            <button
                              onClick={() => handleMoveCustomOrder(site, 'down')}
                              disabled={!editableSiteIds.has(site.id) || orderingSiteId === site.id}
                              className="btn btn-link"
                            >
                              ↓
                            </button>
                          </>
                        )}
                        <button
                          onClick={() => handleOpenSiteApiKey(site)}
                          className="btn btn-link btn-link-primary"
                        >
                          添加 Key
                        </button>
                        <button
                          onClick={() => openEdit(site)}
                          disabled={!editableSiteIds.has(site.id)}
                          className="btn btn-link btn-link-primary"
                        >
                          编辑
                        </button>
                        <button
                          onClick={() => handleToggleStatus(site)}
                          disabled={!editableSiteIds.has(site.id) || togglingSiteId === site.id}
                          className={`btn btn-link ${site.status === 'disabled' ? 'btn-link-primary' : 'btn-link-warning'}`}
                        >
                          {togglingSiteId === site.id ? <span className="spinner spinner-sm" /> : (site.status === 'disabled' ? '启用' : '禁用')}
                        </button>
                        <button
                          onClick={() => handleDelete(site)}
                          disabled={!editableSiteIds.has(site.id) || deleting === site.id}
                          className="btn btn-link btn-link-danger"
                        >
                          {deleting === site.id ? <span className="spinner spinner-sm" /> : null}
                          删除
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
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
            <div className="empty-state-title">{enabledOnly ? tr('暂无启用的站点') : '暂无站点'}</div>
            <div className="empty-state-desc">{enabledOnly ? tr('关闭“隐藏已禁用”可查看已禁用项。') : '点击“+ 添加站点”开始使用。'}</div>
          </div>
        )}
      </div>
    </div>
  );
}
