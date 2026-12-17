import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../api.js';
import { useToast } from '../components/Toast.js';
import { useIsMobile } from '../components/useIsMobile.js';
import ChangeKeyModal from '../components/ChangeKeyModal.js';
import ModernSelect from '../components/ModernSelect.js';
import ResponsiveFormGrid from '../components/ResponsiveFormGrid.js';
import FactoryResetModal from './settings/FactoryResetModal.js';
import { useTunnelClientView } from './helpers/useTunnelClientView.js';
import {
  createCodexDefaultHighReasoningVisualPreset,
  createVisualPayloadRule,
  isVisualPayloadRuleBlank,
  payloadRulesToVisualRules,
  type PayloadRuleAction,
  type VisualPayloadRule,
  type VisualPayloadRuleValueMode,
  visualRulesToPayloadRules,
} from './settings/payloadRulesVisual.js';
import { PAYLOAD_RULE_PROTOCOL_OPTIONS } from './settings/payloadRuleProtocolOptions.js';
import UpdateCenterSection from './settings/UpdateCenterSection.js';
import RedactionSettingsCard, {
  emptyRedactionDraft,
  normalizeRedactionDraft,
  type RedactionSettingsDraft,
} from './settings/RedactionSettingsCard.js';
import {
  applyRoutingProfilePreset,
  resolveRoutingProfilePreset,
  type RoutingWeights,
} from './helpers/routingProfiles.js';
import { clearAuthSession } from '../authSession.js';
import { clearAppInstallationState } from '../appLocalState.js';
import {
  CHECKIN_INTERVAL_OPTIONS,
  CHECKIN_SCHEDULE_MODE_OPTIONS,
  PAYLOAD_RULES_EDITOR_SECTIONS,
  PAYLOAD_RULE_ACTION_OPTIONS,
  PAYLOAD_RULE_VALUE_MODE_OPTIONS,
  ROUTE_COOLDOWN_UNIT_OPTIONS,
  buildShorthandConnectionString,
  createEmptyPayloadRuleDrafts,
  defaultWeights,
  getDialectDefaults,
  inferUrlDialect,
  normalizePayloadRulesForEditor,
  parsePayloadRulesFromDrafts,
  resolveRouteCooldownInput,
  toRouteCooldownSeconds,
  type DbDialect,
  type PayloadRulesEditorDrafts,
  type RouteCooldownUnit,
  type ShorthandConnection,
} from './settings/settingsConfig.js';
import { tr } from '../i18n.js';

const FACTORY_RESET_ADMIN_TOKEN = 'change-me-admin-token';
const FACTORY_RESET_CONFIRM_SECONDS = 3;
type SettingsPillTone = 'neutral' | 'primary' | 'danger' | 'warning';

type RuntimeSettings = {
  redaction: RedactionSettingsDraft;
  tunnelDashboardAccess?: boolean;
  tunnelEnabled?: boolean;
  checkinCron: string;
  checkinScheduleMode: 'cron' | 'interval';
  checkinIntervalHours: number;
  turnstileSolverEnabled: boolean;
  turnstileSolverBaseUrl: string;
  turnstileSolverApiKeyMasked: string;
  turnstileSolverTimeoutSeconds: number;
  balanceRefreshCron: string;
  logCleanupCron: string;
  logCleanupUsageLogsEnabled: boolean;
  logCleanupProgramLogsEnabled: boolean;
  logCleanupRetentionDays: number;
  sensitiveWordDetectionEnabled: boolean;
  antiProbeMinTextLength: number;
  codexUpstreamWebsocketEnabled: boolean;
  streamIncludeUsageEnabled: boolean;
  contextAwareRouting: 'off' | 'exclude_known' | 'strict';
  contextRoutingMarginPct: number;
  contextRoutingDefaultOutputTokens: number;
  responsesCompactFallbackToResponsesEnabled: boolean;
  disableCrossProtocolFallback: boolean;
  proxySessionChannelConcurrencyLimit: number;
  proxySessionChannelQueueWaitMs: number;
  routingFallbackUnitCost: number;
  proxyFirstByteTimeoutSec: number;
  proxyFirstByteWindowFloorSec: number;
  proxyRouteProbeRate: number;
  proxyConcurrencySpreadEnabled: boolean;
  routeFailureCooldownMaxValue: number;
  routeFailureCooldownMaxUnit: RouteCooldownUnit;
  routeProbabilityFloor: number;
  routeQuotaExhaustionExclude: boolean;
  routingWeights: RoutingWeights;
  defaultRoutingStrategy?: string;
  proxyErrorKeywords: string[];
  proxyEmptyContentFailEnabled: boolean;
  adminIpAllowlist?: string[];
  currentAdminIp?: string;
};

type DatabaseMigrationSummary = {
  dialect: DbDialect;
  connection: string;
  overwrite: boolean;
  version: string;
  timestamp: number;
  rows: {
    sites: number;
    accounts: number;
    accountTokens: number;
    tokenRoutes: number;
    routeChannels: number;
    settings: number;
  };
};

type RuntimeDatabaseState = {
  active: {
    dialect: DbDialect;
    connection: string;
    ssl: boolean;
  };
  saved: {
    dialect: DbDialect;
    connection: string;
    ssl: boolean;
  } | null;
  restartRequired: boolean;
};

export default function Settings() {
  const isMobile = useIsMobile();
  // Server answer wins once /api/settings/runtime has loaded; the hostname
  // heuristic only covers the window before it arrives (and offline shells).
  const [serverTunnelClientView, setServerTunnelClientView] = useState<boolean | null>(null);
  const isTunnelClientView = useTunnelClientView(serverTunnelClientView);
  const [runtime, setRuntime] = useState<RuntimeSettings>({
    redaction: emptyRedactionDraft(),
    tunnelDashboardAccess: false,
    tunnelEnabled: false,
    checkinCron: '0 8 * * *',
    checkinScheduleMode: 'cron',
    checkinIntervalHours: 6,
    // Turnstile 过盾求解器：默认关闭，与历史版本行为一致
    turnstileSolverEnabled: false,
    turnstileSolverBaseUrl: '',
    turnstileSolverApiKeyMasked: '',
    turnstileSolverTimeoutSeconds: 60,
    balanceRefreshCron: '0 * * * *',
    logCleanupCron: '0 6 * * *',
    logCleanupUsageLogsEnabled: false,
    logCleanupProgramLogsEnabled: false,
    logCleanupRetentionDays: 30,
    sensitiveWordDetectionEnabled: true,
    antiProbeMinTextLength: 8,
    codexUpstreamWebsocketEnabled: false,
    streamIncludeUsageEnabled: true,
    contextAwareRouting: 'exclude_known',
    contextRoutingMarginPct: 5,
    contextRoutingDefaultOutputTokens: 8192,
    responsesCompactFallbackToResponsesEnabled: false,
    disableCrossProtocolFallback: false,
    proxySessionChannelConcurrencyLimit: 2,
    proxySessionChannelQueueWaitMs: 1500,
    routingFallbackUnitCost: 1,
    proxyFirstByteTimeoutSec: 15,
    proxyFirstByteWindowFloorSec: 30,
    proxyRouteProbeRate: 0.15,
    proxyConcurrencySpreadEnabled: true,
    routeFailureCooldownMaxValue: 30,
    routeFailureCooldownMaxUnit: 'day',
    routeProbabilityFloor: 0.05,
    routeQuotaExhaustionExclude: true,
    routingWeights: defaultWeights,
    defaultRoutingStrategy: 'weighted',
    proxyErrorKeywords: [],
    proxyEmptyContentFailEnabled: false,
  });
  const [proxyErrorKeywordsText, setProxyErrorKeywordsText] = useState('');
  const [maskedToken, setMaskedToken] = useState('');
  const [loading, setLoading] = useState(true);
  const [savingSchedule, setSavingSchedule] = useState(false);
  const [testingCheckin, setTestingCheckin] = useState(false);
  // Turnstile 求解器 API Key：显示服务端掩码，只有用户输入的新值才提交；
  // 留空提交 = 保留已存 key（自建求解器通常根本不需要 key）。
  const [turnstileSolverApiKeyDraft, setTurnstileSolverApiKeyDraft] = useState('');
  const [savingProxyTransport, setSavingProxyTransport] = useState(false);
  const [savingProxyFailureRules, setSavingProxyFailureRules] = useState(false);
  const [payloadVisualRules, setPayloadVisualRules] = useState<VisualPayloadRule[]>([]);
  const [payloadRuleDrafts, setPayloadRuleDrafts] = useState<PayloadRulesEditorDrafts>(createEmptyPayloadRuleDrafts());
  const [payloadAdvancedDirty, setPayloadAdvancedDirty] = useState(false);
  const [savingPayloadRules, setSavingPayloadRules] = useState(false);
  const [showPayloadRulesEditor, setShowPayloadRulesEditor] = useState(false);
  const [savingRouting, setSavingRouting] = useState(false);
  const [showAdvancedRouting, setShowAdvancedRouting] = useState(false);
  const [savingSecurity, setSavingSecurity] = useState(false);
  const [adminIpAllowlistText, setAdminIpAllowlistText] = useState('');
  const [clearingCache, setClearingCache] = useState(false);
  const [migrationDialect, setMigrationDialect] = useState<DbDialect>('postgres');
  const [migrationConnectionString, setMigrationConnectionString] = useState('');
  const [connectionMode, setConnectionMode] = useState<'shorthand' | 'advanced'>('shorthand');
  const [showShorthandOptional, setShowShorthandOptional] = useState(false);
  const [shorthandConnection, setShorthandConnection] = useState<ShorthandConnection>({
    host: '',
    user: '',
    password: '',
    port: '5432',
    database: 'postgres',
  });
  const [migrationOverwrite, setMigrationOverwrite] = useState(true);
  const [migrationSsl, setMigrationSsl] = useState(false);
  const [testingMigrationConnection, setTestingMigrationConnection] = useState(false);
  const [migratingDatabase, setMigratingDatabase] = useState(false);
  const [savingRuntimeDatabase, setSavingRuntimeDatabase] = useState(false);
  const [migrationSummary, setMigrationSummary] = useState<DatabaseMigrationSummary | null>(null);
  const [runtimeDatabaseState, setRuntimeDatabaseState] = useState<RuntimeDatabaseState | null>(null);
  const [showChangeKey, setShowChangeKey] = useState(false);
  const [factoryResetOpen, setFactoryResetOpen] = useState(false);
  const [factoryResetting, setFactoryResetting] = useState(false);
  const [factoryResetSecondsLeft, setFactoryResetSecondsLeft] = useState(FACTORY_RESET_CONFIRM_SECONDS);
  const toast = useToast();

  const activeRoutingProfile = useMemo(
    () => resolveRoutingProfilePreset(runtime.routingWeights),
    [runtime.routingWeights],
  );

  const configuredPayloadRuleCount = useMemo(
    () => payloadVisualRules.filter((rule) => !isVisualPayloadRuleBlank(rule)).length,
    [payloadVisualRules],
  );

  const generatedConnectionString = useMemo(() => (
    buildShorthandConnectionString(migrationDialect, shorthandConnection)
  ), [migrationDialect, shorthandConnection]);

  const effectiveMigrationConnectionString = useMemo(() => {
    if (migrationDialect === 'sqlite') return migrationConnectionString.trim();
    if (connectionMode === 'advanced') return migrationConnectionString.trim();
    return generatedConnectionString.trim();
  }, [connectionMode, generatedConnectionString, migrationConnectionString, migrationDialect]);

  useEffect(() => {
    const defaults = getDialectDefaults(migrationDialect);
    if (migrationDialect === 'sqlite') {
      setConnectionMode('advanced');
      return;
    }
    setShorthandConnection((prev) => ({
      ...prev,
      port: defaults.port,
      database: defaults.database,
    }));
  }, [migrationDialect]);

  useEffect(() => {
    if (!factoryResetOpen) {
      setFactoryResetSecondsLeft(FACTORY_RESET_CONFIRM_SECONDS);
      return;
    }
    setFactoryResetSecondsLeft(FACTORY_RESET_CONFIRM_SECONDS);
    const timer = globalThis.setInterval(() => {
      setFactoryResetSecondsLeft((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => globalThis.clearInterval(timer);
  }, [factoryResetOpen]);

  const inputStyle: React.CSSProperties = {
    width: '100%',
    minHeight: 40,
    padding: '10px 14px',
    border: '1px solid var(--color-border)',
    borderRadius: 'var(--radius-sm)',
    fontSize: 13,
    outline: 'none',
    background: 'var(--color-bg-inset)',
    color: 'var(--color-text-primary)',
  };
  const settingsModernCardStyle: React.CSSProperties = {
    padding: isMobile ? 20 : 24,
    display: 'flex',
    flexDirection: 'column',
    gap: 16,
  };
  const settingsModernHeaderStyle: React.CSSProperties = {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    gap: 12,
    flexWrap: 'wrap',
  };
  const settingsModernTitleBlockStyle: React.CSSProperties = {
    display: 'grid',
    gap: 6,
    minWidth: 0,
  };
  const settingsModernTitleStyle: React.CSSProperties = {
    fontSize: 15,
    fontWeight: 600,
    lineHeight: 1.35,
    color: 'var(--color-text-primary)',
  };
  const settingsModernDescriptionStyle: React.CSSProperties = {
    fontSize: 12,
    lineHeight: 1.75,
    color: 'var(--color-text-muted)',
  };
  const settingsModernPillRowStyle: React.CSSProperties = {
    display: 'flex',
    flexWrap: 'wrap',
    gap: 8,
  };
  const settingsModernToggleStyle: React.CSSProperties = {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    gap: isMobile ? 12 : 16,
    padding: '14px 16px',
    borderRadius: 'var(--radius-md)',
    border: '1px solid var(--color-border-light)',
    background: 'color-mix(in srgb, var(--color-bg) 78%, var(--color-bg-card))',
    cursor: 'pointer',
  };
  const settingsModernToggleCopyStyle: React.CSSProperties = {
    display: 'grid',
    gap: 6,
    minWidth: 0,
  };
  const settingsModernFieldCardStyle: React.CSSProperties = {
    display: 'grid',
    gap: 10,
    padding: '14px 16px',
    borderRadius: 'var(--radius-md)',
    border: '1px solid var(--color-border-light)',
    background: 'color-mix(in srgb, var(--color-bg) 82%, var(--color-bg-card))',
  };
  const settingsModernFieldLabelStyle: React.CSSProperties = {
    fontSize: 12,
    fontWeight: 600,
    color: 'var(--color-text-secondary)',
  };
  const settingsModernGroupTitleStyle: React.CSSProperties = {
    fontSize: 12,
    fontWeight: 600,
    color: 'var(--color-text-secondary)',
  };
  const settingsModernFieldHintStyle: React.CSSProperties = {
    fontSize: 12,
    lineHeight: 1.7,
    color: 'var(--color-text-muted)',
    marginTop: -2,
  };
  const settingsModernActionsStyle: React.CSSProperties = {
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 10,
  };

  const getSettingsPillStyle = (tone: SettingsPillTone): React.CSSProperties => {
    const toneStyles: Record<SettingsPillTone, React.CSSProperties> = {
      neutral: {
        borderColor: 'color-mix(in srgb, var(--color-text-muted) 12%, var(--color-border-light))',
        background: 'color-mix(in srgb, var(--color-text-muted) 8%, var(--color-bg-card))',
        color: 'var(--color-text-secondary)',
      },
      primary: {
        borderColor: 'color-mix(in srgb, var(--color-primary) 20%, var(--color-border-light))',
        background: 'var(--color-selection-bg)',
        color: 'var(--color-primary)',
      },
      warning: {
        borderColor: 'color-mix(in srgb, var(--color-warning) 20%, var(--color-border-light))',
        background: 'color-mix(in srgb, var(--color-warning-soft) 68%, var(--color-bg-card))',
        color: 'var(--color-warning)',
      },
      danger: {
        borderColor: 'color-mix(in srgb, var(--color-danger) 20%, var(--color-border-light))',
        background: 'color-mix(in srgb, var(--color-danger-soft) 66%, var(--color-bg-card))',
        color: 'var(--color-danger)',
      },
    };

    return {
      display: 'inline-flex',
      alignItems: 'center',
      gap: 6,
      padding: '5px 10px',
      borderRadius: 999,
      border: '1px solid var(--color-border-light)',
      fontSize: 12,
      fontWeight: 600,
      lineHeight: 1.2,
      whiteSpace: 'nowrap',
      ...toneStyles[tone],
    };
  };

  const proxyTransportQueueLabel = `${tr('会话池')} ${runtime.proxySessionChannelConcurrencyLimit} ${tr('并发')} / ${runtime.proxySessionChannelQueueWaitMs}ms`;

  const syncPayloadRuleDraftsFromObject = (value: unknown) => {
    setPayloadRuleDrafts(normalizePayloadRulesForEditor(value));
    setPayloadAdvancedDirty(false);
  };

  const syncPayloadVisualRulesFromObject = (value: unknown) => {
    setPayloadVisualRules(payloadRulesToVisualRules(value));
  };

  const applyVisualPayloadRules = (
    nextRulesOrUpdater: VisualPayloadRule[] | ((current: VisualPayloadRule[]) => VisualPayloadRule[]),
  ) => {
    setPayloadVisualRules((currentRules) => {
      const nextRules = typeof nextRulesOrUpdater === 'function'
        ? nextRulesOrUpdater(currentRules)
        : nextRulesOrUpdater;
      const serialized = visualRulesToPayloadRules(nextRules);
      if (serialized.success) {
        syncPayloadRuleDraftsFromObject(serialized.value);
      }
      return nextRules;
    });
  };

  const loadSettings = async () => {
    setLoading(true);
    try {
      const [authInfo, runtimeInfo, runtimeDatabaseInfo] = await Promise.all([
        api.getAuthInfo(),
        api.getRuntimeSettings(),
        api.getRuntimeDatabaseConfig(),
      ]);
      setMaskedToken(authInfo.masked || '****');
      const routeCooldownInput = resolveRouteCooldownInput(runtimeInfo.tokenRouterFailureCooldownMaxSec);
      setRuntime({
        checkinCron: runtimeInfo.checkinCron || '0 8 * * *',
        checkinScheduleMode: runtimeInfo.checkinScheduleMode === 'interval' ? 'interval' : 'cron',
        checkinIntervalHours: Number(runtimeInfo.checkinIntervalHours) >= 1
          ? Math.min(24, Math.trunc(Number(runtimeInfo.checkinIntervalHours)))
          : 6,
        turnstileSolverEnabled: !!runtimeInfo.turnstileSolverEnabled,
        turnstileSolverBaseUrl: String(runtimeInfo.turnstileSolverBaseUrl || ''),
        turnstileSolverApiKeyMasked: String(runtimeInfo.turnstileSolverApiKeyMasked || ''),
        turnstileSolverTimeoutSeconds: Number(runtimeInfo.turnstileSolverTimeoutSeconds) >= 15
          ? Math.min(180, Math.trunc(Number(runtimeInfo.turnstileSolverTimeoutSeconds)))
          : 60,
        balanceRefreshCron: runtimeInfo.balanceRefreshCron || '0 * * * *',
        logCleanupCron: runtimeInfo.logCleanupCron || '0 6 * * *',
        logCleanupUsageLogsEnabled: !!runtimeInfo.logCleanupUsageLogsEnabled,
        logCleanupProgramLogsEnabled: !!runtimeInfo.logCleanupProgramLogsEnabled,
        logCleanupRetentionDays: Number(runtimeInfo.logCleanupRetentionDays) >= 1
          ? Math.trunc(Number(runtimeInfo.logCleanupRetentionDays))
          : 30,
        redaction: normalizeRedactionDraft(runtimeInfo.redaction),
        sensitiveWordDetectionEnabled: runtimeInfo.sensitiveWordDetectionEnabled !== false,
        antiProbeMinTextLength: Number(runtimeInfo.antiProbeMinTextLength) >= 1
          ? Math.trunc(Number(runtimeInfo.antiProbeMinTextLength))
          : 8,
        codexUpstreamWebsocketEnabled: !!runtimeInfo.codexUpstreamWebsocketEnabled,
        streamIncludeUsageEnabled: runtimeInfo.streamIncludeUsageEnabled !== false,
        contextAwareRouting: runtimeInfo.contextAwareRouting === 'off' || runtimeInfo.contextAwareRouting === 'strict'
          ? runtimeInfo.contextAwareRouting
          : 'exclude_known',
        contextRoutingMarginPct: Number(runtimeInfo.contextRoutingMarginPct) >= 0
          ? Math.min(50, Number(runtimeInfo.contextRoutingMarginPct))
          : 5,
        contextRoutingDefaultOutputTokens: Number(runtimeInfo.contextRoutingDefaultOutputTokens) >= 0
          ? Math.trunc(Number(runtimeInfo.contextRoutingDefaultOutputTokens))
          : 8192,
        responsesCompactFallbackToResponsesEnabled: !!runtimeInfo.responsesCompactFallbackToResponsesEnabled,
        disableCrossProtocolFallback: !!runtimeInfo.disableCrossProtocolFallback,
        proxySessionChannelConcurrencyLimit: Number(runtimeInfo.proxySessionChannelConcurrencyLimit) >= 0
          ? Math.trunc(Number(runtimeInfo.proxySessionChannelConcurrencyLimit))
          : 2,
        proxySessionChannelQueueWaitMs: Number(runtimeInfo.proxySessionChannelQueueWaitMs) >= 0
          ? Math.trunc(Number(runtimeInfo.proxySessionChannelQueueWaitMs))
          : 1500,
        routingFallbackUnitCost: Number(runtimeInfo.routingFallbackUnitCost) > 0
          ? Number(runtimeInfo.routingFallbackUnitCost)
          : 1,
        proxyFirstByteTimeoutSec: Number(runtimeInfo.proxyFirstByteTimeoutSec) >= 0
          ? Math.trunc(Number(runtimeInfo.proxyFirstByteTimeoutSec))
          : 15,
        proxyFirstByteWindowFloorSec: Number(runtimeInfo.proxyFirstByteWindowFloorSec) >= 0
          ? Math.trunc(Number(runtimeInfo.proxyFirstByteWindowFloorSec))
          : 30,
        proxyRouteProbeRate: Number(runtimeInfo.proxyRouteProbeRate) >= 0 && Number(runtimeInfo.proxyRouteProbeRate) <= 1
          ? Number(runtimeInfo.proxyRouteProbeRate)
          : 0.15,
        proxyConcurrencySpreadEnabled: runtimeInfo.proxyConcurrencySpreadEnabled !== false,
        routeFailureCooldownMaxValue: routeCooldownInput.value,
        routeFailureCooldownMaxUnit: routeCooldownInput.unit,
        routeProbabilityFloor: Number(runtimeInfo.routeProbabilityFloor) >= 0.03 && Number(runtimeInfo.routeProbabilityFloor) <= 0.15
          ? Number(runtimeInfo.routeProbabilityFloor)
          : 0.05,
        routeQuotaExhaustionExclude: runtimeInfo.routeQuotaExhaustionExclude !== false,
        routingWeights: {
          ...defaultWeights,
          ...(runtimeInfo.routingWeights || {}),
        },
        defaultRoutingStrategy: runtimeInfo.defaultRoutingStrategy || 'weighted',
        proxyErrorKeywords: Array.isArray(runtimeInfo.proxyErrorKeywords)
          ? runtimeInfo.proxyErrorKeywords.filter((item: unknown) => typeof item === 'string')
          : [],
        proxyEmptyContentFailEnabled: !!runtimeInfo.proxyEmptyContentFailEnabled,
        adminIpAllowlist: Array.isArray(runtimeInfo.adminIpAllowlist)
          ? runtimeInfo.adminIpAllowlist.filter((item: unknown) => typeof item === 'string')
          : [],
        tunnelDashboardAccess: !!runtimeInfo.tunnelDashboardAccess,
        tunnelEnabled: !!runtimeInfo.tunnelEnabled,
        currentAdminIp: typeof runtimeInfo.currentAdminIp === 'string' ? runtimeInfo.currentAdminIp : '',
      });
      setServerTunnelClientView(
        typeof runtimeInfo.tunnelClientView === 'boolean' ? runtimeInfo.tunnelClientView : null,
      );
      setProxyErrorKeywordsText(
        Array.isArray(runtimeInfo.proxyErrorKeywords)
          ? runtimeInfo.proxyErrorKeywords.filter((item: unknown) => typeof item === 'string').join('\n')
          : '',
      );
      syncPayloadRuleDraftsFromObject(runtimeInfo.payloadRules);
      syncPayloadVisualRulesFromObject(runtimeInfo.payloadRules);
      setAdminIpAllowlistText(
        Array.isArray(runtimeInfo.adminIpAllowlist)
          ? runtimeInfo.adminIpAllowlist.join('\n')
          : '',
      );
      if (runtimeDatabaseInfo?.active?.dialect) {
        const preferredDialect = (runtimeDatabaseInfo?.saved?.dialect || runtimeDatabaseInfo.active.dialect) as DbDialect;
        setMigrationDialect(preferredDialect);
      }
      setRuntimeDatabaseState({
        active: {
          dialect: (runtimeDatabaseInfo?.active?.dialect || 'sqlite') as DbDialect,
          connection: String(runtimeDatabaseInfo?.active?.connection || ''),
          ssl: !!runtimeDatabaseInfo?.active?.ssl,
        },
        saved: runtimeDatabaseInfo?.saved
          ? {
            dialect: runtimeDatabaseInfo.saved.dialect as DbDialect,
            connection: String(runtimeDatabaseInfo.saved.connection || ''),
            ssl: !!runtimeDatabaseInfo.saved.ssl,
          }
          : null,
        restartRequired: !!runtimeDatabaseInfo?.restartRequired,
      });
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('加载设置失败'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

    const parseProxyErrorKeywords = (raw: string) => raw
    .split(/\r?\n|,/g)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  const saveSchedule = async () => {
    setSavingSchedule(true);
    try {
      await api.updateRuntimeSettings({
        checkinCron: runtime.checkinCron,
        checkinScheduleMode: runtime.checkinScheduleMode,
        checkinIntervalHours: runtime.checkinIntervalHours,
        turnstileSolverEnabled: runtime.turnstileSolverEnabled,
        turnstileSolverBaseUrl: runtime.turnstileSolverBaseUrl,
        // 只有用户输入了新 key 才提交；留空 = 保留服务端已存的 key。
        ...(turnstileSolverApiKeyDraft.trim() ? { turnstileSolverApiKey: turnstileSolverApiKeyDraft.trim() } : {}),
        turnstileSolverTimeoutSeconds: runtime.turnstileSolverTimeoutSeconds,
        balanceRefreshCron: runtime.balanceRefreshCron,
        logCleanupCron: runtime.logCleanupCron,
        logCleanupUsageLogsEnabled: runtime.logCleanupUsageLogsEnabled,
        logCleanupProgramLogsEnabled: runtime.logCleanupProgramLogsEnabled,
        logCleanupRetentionDays: runtime.logCleanupRetentionDays,
      });
      toast.success(tr('定时任务设置已保存'));
      setTurnstileSolverApiKeyDraft('');
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingSchedule(false);
    }
  };

  const triggerScheduleCheckin = async () => {
    setTestingCheckin(true);
    try {
      await api.triggerCheckinAll();
      toast.success(tr('已开始全部签到，请稍后查看签到日志'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('触发签到失败'));
    } finally {
      setTestingCheckin(false);
    }
  };

  const saveProxyTransportSettings = async () => {
    setSavingProxyTransport(true);
    try {
      const res = await api.updateRuntimeSettings({
        codexUpstreamWebsocketEnabled: runtime.codexUpstreamWebsocketEnabled,
        streamIncludeUsageEnabled: runtime.streamIncludeUsageEnabled,
        contextAwareRouting: runtime.contextAwareRouting,
        contextRoutingMarginPct: runtime.contextRoutingMarginPct,
        contextRoutingDefaultOutputTokens: runtime.contextRoutingDefaultOutputTokens,
        responsesCompactFallbackToResponsesEnabled: runtime.responsesCompactFallbackToResponsesEnabled,
        proxySessionChannelConcurrencyLimit: runtime.proxySessionChannelConcurrencyLimit,
        proxySessionChannelQueueWaitMs: runtime.proxySessionChannelQueueWaitMs,
      });
      setRuntime((prev) => ({
        ...prev,
        codexUpstreamWebsocketEnabled: typeof res?.codexUpstreamWebsocketEnabled === 'boolean'
          ? res.codexUpstreamWebsocketEnabled
          : prev.codexUpstreamWebsocketEnabled,
        streamIncludeUsageEnabled: typeof res?.streamIncludeUsageEnabled === 'boolean'
          ? res.streamIncludeUsageEnabled
          : prev.streamIncludeUsageEnabled,
        contextAwareRouting: res?.contextAwareRouting === 'off' || res?.contextAwareRouting === 'strict'
          ? res.contextAwareRouting
          : (res?.contextAwareRouting === 'exclude_known' ? 'exclude_known' : prev.contextAwareRouting),
        contextRoutingMarginPct: Number(res?.contextRoutingMarginPct) >= 0
          ? Math.min(50, Number(res.contextRoutingMarginPct))
          : prev.contextRoutingMarginPct,
        contextRoutingDefaultOutputTokens: Number(res?.contextRoutingDefaultOutputTokens) >= 0
          ? Math.trunc(Number(res.contextRoutingDefaultOutputTokens))
          : prev.contextRoutingDefaultOutputTokens,
        responsesCompactFallbackToResponsesEnabled: typeof res?.responsesCompactFallbackToResponsesEnabled === 'boolean'
          ? res.responsesCompactFallbackToResponsesEnabled
          : prev.responsesCompactFallbackToResponsesEnabled,
        proxySessionChannelConcurrencyLimit: Number(res?.proxySessionChannelConcurrencyLimit) >= 0
          ? Math.trunc(Number(res.proxySessionChannelConcurrencyLimit))
          : prev.proxySessionChannelConcurrencyLimit,
        proxySessionChannelQueueWaitMs: Number(res?.proxySessionChannelQueueWaitMs) >= 0
          ? Math.trunc(Number(res.proxySessionChannelQueueWaitMs))
          : prev.proxySessionChannelQueueWaitMs,
      }));
      toast.success(tr('传输与会话并发设置已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingProxyTransport(false);
    }
  };

  const saveProxyFailureRules = async () => {
    setSavingProxyFailureRules(true);
    try {
      const keywords = parseProxyErrorKeywords(proxyErrorKeywordsText);
      const res = await api.updateRuntimeSettings({
        proxyErrorKeywords: keywords,
        proxyEmptyContentFailEnabled: runtime.proxyEmptyContentFailEnabled,
      });
      const nextKeywords = Array.isArray(res?.proxyErrorKeywords)
        ? res.proxyErrorKeywords
        : keywords;
      setRuntime((prev) => ({
        ...prev,
        proxyErrorKeywords: nextKeywords,
        proxyEmptyContentFailEnabled: typeof res?.proxyEmptyContentFailEnabled === 'boolean'
          ? res.proxyEmptyContentFailEnabled
          : prev.proxyEmptyContentFailEnabled,
      }));
      setProxyErrorKeywordsText(nextKeywords.join('\n'));
      toast.success(tr('代理失败规则已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingProxyFailureRules(false);
    }
  };

  const savePayloadRules = async () => {
    const nextPayloadRules = payloadAdvancedDirty
      ? parsePayloadRulesFromDrafts(payloadRuleDrafts)
      : visualRulesToPayloadRules(payloadVisualRules);
    if (!nextPayloadRules.success) {
      toast.error(nextPayloadRules.message);
      return;
    }

    setSavingPayloadRules(true);
    try {
      const res = await api.updateRuntimeSettings({
        payloadRules: nextPayloadRules.value,
      });
      syncPayloadRuleDraftsFromObject(res?.payloadRules);
      syncPayloadVisualRulesFromObject(res?.payloadRules);
      toast.success(tr('Payload 规则已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存 Payload 规则失败'));
    } finally {
      setSavingPayloadRules(false);
    }
  };

  const applyCodexDefaultHighReasoningPreset = () => {
    applyVisualPayloadRules((currentRules) => [
      ...currentRules.filter((rule) => !isVisualPayloadRuleBlank(rule)),
      ...createCodexDefaultHighReasoningVisualPreset(),
    ]);
    setShowPayloadRulesEditor(true);
    toast.success(tr('已填入 Codex 默认高推理预设'));
  };

  const addPayloadVisualRule = () => {
    applyVisualPayloadRules((currentRules) => [
      ...currentRules,
      createVisualPayloadRule(),
    ]);
  };

  const updatePayloadVisualRule = (ruleId: string, patch: Partial<VisualPayloadRule>) => {
    applyVisualPayloadRules((currentRules) => currentRules.map((rule) => {
      if (rule.id !== ruleId) return rule;
      const nextAction = (patch.action ?? rule.action) as PayloadRuleAction;
      const nextValueMode = patch.valueMode ?? (
        nextAction === 'default-raw' || nextAction === 'override-raw'
          ? 'json'
          : rule.valueMode
      );
      return {
        ...rule,
        ...patch,
        action: nextAction,
        valueMode: nextAction === 'filter' ? 'text' : nextValueMode,
        value: nextAction === 'filter' ? '' : (patch.value ?? rule.value),
      };
    }));
  };

  const removePayloadVisualRule = (ruleId: string) => {
    applyVisualPayloadRules((currentRules) => currentRules.filter((rule) => rule.id !== ruleId));
  };

  const syncVisualRulesFromAdvancedJson = () => {
    const parsedPayloadRules = parsePayloadRulesFromDrafts(payloadRuleDrafts);
    if (!parsedPayloadRules.success) {
      toast.error(parsedPayloadRules.message);
      return;
    }
    syncPayloadVisualRulesFromObject(parsedPayloadRules.value);
    setPayloadAdvancedDirty(false);
    toast.success(tr('已将高级 JSON 同步到可视化规则'));
  };

  const saveRouting = async () => {
    setSavingRouting(true);
    try {
      await api.updateRuntimeSettings({
        routingWeights: runtime.routingWeights,
        defaultRoutingStrategy: runtime.defaultRoutingStrategy || 'weighted',
        routingFallbackUnitCost: runtime.routingFallbackUnitCost,
        proxyFirstByteTimeoutSec: Number.isFinite(runtime.proxyFirstByteTimeoutSec)
          ? Math.max(0, Math.trunc(runtime.proxyFirstByteTimeoutSec))
          : 0,
        proxyFirstByteWindowFloorSec: Number.isFinite(runtime.proxyFirstByteWindowFloorSec)
          ? Math.max(0, Math.trunc(runtime.proxyFirstByteWindowFloorSec))
          : 30,
        proxyRouteProbeRate: Number.isFinite(runtime.proxyRouteProbeRate)
          ? Math.min(1, Math.max(0, runtime.proxyRouteProbeRate))
          : 0.15,
        proxyConcurrencySpreadEnabled: runtime.proxyConcurrencySpreadEnabled !== false,
        tokenRouterFailureCooldownMaxSec: toRouteCooldownSeconds(
          runtime.routeFailureCooldownMaxValue,
          runtime.routeFailureCooldownMaxUnit,
        ),
        routeProbabilityFloor: Number.isFinite(runtime.routeProbabilityFloor)
          ? Math.min(0.15, Math.max(0.03, runtime.routeProbabilityFloor))
          : 0.05,
        routeQuotaExhaustionExclude: runtime.routeQuotaExhaustionExclude !== false,
        disableCrossProtocolFallback: runtime.disableCrossProtocolFallback,
      });
      toast.success(tr('路由策略已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingRouting(false);
    }
  };

  const applyRoutingPreset = (preset: 'balanced' | 'stable' | 'cost') => {
    setRuntime((prev) => ({
      ...prev,
      routingWeights: applyRoutingProfilePreset(preset),
    }));
  };

  const saveSecuritySettings = async () => {
    if (isTunnelClientView) {
      toast.error(tr('通过公网隧道时不允许修改会话与安全设置'));
      return;
    }
    setSavingSecurity(true);
    try {
      const allowlist = adminIpAllowlistText
        .split(/\r?\n|,/g)
        .map((item) => item.trim())
        .filter((item) => item.length > 0);
      const res = await api.updateRuntimeSettings({
        adminIpAllowlist: allowlist,
      });
      setRuntime((prev) => ({
        ...prev,
        adminIpAllowlist: allowlist,
        currentAdminIp: typeof res?.currentAdminIp === 'string'
          ? res.currentAdminIp
          : prev.currentAdminIp,
      }));
      toast.success(tr('安全设置已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingSecurity(false);
    }
  };

  const handleClearCache = async () => {
    if (!window.confirm(tr('确认清理模型缓存并重建路由？'))) return;
    setClearingCache(true);
    try {
      const res = await api.clearRuntimeCache();
      toast.success(`缓存已清理（模型缓存 ${res.deletedModelAvailability || 0} 条）`);
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('清理缓存失败'));
    } finally {
      setClearingCache(false);
    }
  };

  const saveRedactionSettings = async (next: RedactionSettingsDraft) => {
    setSavingSecurity(true);
    try {
      const res = await api.updateRuntimeSettings({ redaction: next });
      setRuntime((prev) => ({
        ...prev,
        redaction: normalizeRedactionDraft(res?.redaction ?? next),
      }));
      toast.success(tr('隐私脱敏设置已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingSecurity(false);
    }
  };

  const saveAntiProbeSettings = async () => {
    setSavingSecurity(true);
    try {
      const res = await api.updateRuntimeSettings({
        sensitiveWordDetectionEnabled: runtime.sensitiveWordDetectionEnabled,
        antiProbeMinTextLength: runtime.antiProbeMinTextLength,
      });
      setRuntime((prev) => ({
        ...prev,
        sensitiveWordDetectionEnabled: typeof res?.sensitiveWordDetectionEnabled === 'boolean'
          ? res.sensitiveWordDetectionEnabled
          : prev.sensitiveWordDetectionEnabled,
        antiProbeMinTextLength: Number(res?.antiProbeMinTextLength) >= 1
          ? Math.trunc(Number(res.antiProbeMinTextLength))
          : prev.antiProbeMinTextLength,
      }));
      toast.success(tr('反探测设置已保存'));
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('保存失败'));
    } finally {
      setSavingSecurity(false);
    }
  };

  const closeFactoryResetModal = () => {
    if (factoryResetting) return;
    setFactoryResetOpen(false);
  };

  const handleFactoryReset = async () => {
    if (factoryResetSecondsLeft > 0 || factoryResetting) return;
    setFactoryResetting(true);
    try {
      await api.factoryReset();
      clearAppInstallationState(localStorage);
      window.location.reload();
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || tr('重新初始化系统失败'));
      setFactoryResetting(false);
    }
  };

  const handleTestExternalDatabaseConnection = async () => {
    if (!effectiveMigrationConnectionString) {
      toast.info('Please fill target database connection first');
      return;
    }

    const inferredDialect = inferUrlDialect(effectiveMigrationConnectionString);
    if (migrationDialect === 'sqlite' && inferredDialect) {
      toast.error(`当前选择 SQLite，但连接串是 ${inferredDialect.toUpperCase()} URL，请先切换方言`);
      return;
    }

    setTestingMigrationConnection(true);
    try {
      const res = await api.testExternalDatabaseConnection({
        dialect: migrationDialect,
        connectionString: effectiveMigrationConnectionString,
        ssl: migrationSsl,
      });
      toast.success(`Connection success: ${res.connection || migrationDialect}`);
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || 'Target database connection failed');
    } finally {
      setTestingMigrationConnection(false);
    }
  };

  const handleMigrateToExternalDatabase = async () => {
    if (!effectiveMigrationConnectionString) {
      toast.info('Please fill target database connection first');
      return;
    }

    const inferredDialect = inferUrlDialect(effectiveMigrationConnectionString);
    if (migrationDialect === 'sqlite' && inferredDialect) {
      toast.error(`当前选择 SQLite，但连接串是 ${inferredDialect.toUpperCase()} URL，请先切换方言`);
      return;
    }

    const warning = migrationOverwrite
      ? 'Confirm migration and overwrite existing data in target database?'
      : 'Confirm migration to target database? If target has data, migration may fail.';
    if (!window.confirm(warning)) return;

    setMigratingDatabase(true);
    try {
      const res = await api.migrateExternalDatabase({
        dialect: migrationDialect,
        connectionString: effectiveMigrationConnectionString,
        overwrite: migrationOverwrite,
        ssl: migrationSsl,
      });
      setMigrationSummary(res);
      toast.success(res?.message || 'Database migration completed');
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || 'Database migration failed');
    } finally {
      setMigratingDatabase(false);
    }
  };

  const handleSaveRuntimeDatabaseConfig = async () => {
    if (!effectiveMigrationConnectionString) {
      toast.info('Please fill target database connection first');
      return;
    }

    const inferredDialect = inferUrlDialect(effectiveMigrationConnectionString);
    if (migrationDialect === 'sqlite' && inferredDialect) {
      toast.error(`当前选择 SQLite，但连接串是 ${inferredDialect.toUpperCase()} URL，请先切换方言`);
      return;
    }

    setSavingRuntimeDatabase(true);
    try {
      const res = await api.updateRuntimeDatabaseConfig({
        dialect: migrationDialect,
        connectionString: effectiveMigrationConnectionString,
        ssl: migrationSsl,
      });
      setRuntimeDatabaseState({
        active: {
          dialect: (res?.active?.dialect || 'sqlite') as DbDialect,
          connection: String(res?.active?.connection || ''),
          ssl: !!res?.active?.ssl,
        },
        saved: res?.saved
          ? {
            dialect: res.saved.dialect as DbDialect,
            connection: String(res.saved.connection || ''),
            ssl: !!res.saved.ssl,
          }
          : null,
        restartRequired: !!res?.restartRequired,
      });
      toast.success(res?.message || 'Runtime database config saved');
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      toast.error(errMessage || 'Runtime database config save failed');
    } finally {
      setSavingRuntimeDatabase(false);
    }
  };

  if (loading) {
    return (
      <div className="animate-fade-in">
        <div className="skeleton" style={{ width: 220, height: 28, marginBottom: 20 }} />
        <div className="skeleton" style={{ width: '100%', height: 320, borderRadius: 'var(--radius-sm)' }} />
      </div>
    );
  }

  return (
    <div className="animate-fade-in" style={{ width: '100%', maxWidth: 1320, margin: '0 auto' }}>
      <div className="page-header">
        <h2 className="page-title">{tr('系统设置')}</h2>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 480px), 1fr))', gap: 16 }}>
        <div className="card animate-slide-up stagger-2" style={{ padding: 20, order: 1, height: '100%' }}>
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 12 }}>{tr('重置操作')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.8, marginBottom: 12 }}>{tr('重新拉取站点模型列表并重建路由通道，不影响账号、令牌数据。')}</div>
          <button onClick={handleClearCache} disabled={clearingCache} className="btn btn-ghost" style={{ border: '1px solid var(--color-border)', whiteSpace: 'nowrap' }}>
            {clearingCache ? <><span className="spinner spinner-sm" /> {tr('清理中...')}</> : tr('清除缓存并重建路由')}
          </button>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.8, margin: '14px 0 12px' }}>{tr('清空全部数据库内容并切回默认 SQLite；管理员 Token 保留，完成后自动刷新。')}</div>
          <button
            onClick={() => setFactoryResetOpen(true)}
            disabled={isTunnelClientView}
            title={isTunnelClientView ? tr('公网隧道访问时不可用，请在本机/内网控制台操作') : undefined}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 4,
              fontSize: 13,
              fontWeight: 500,
              padding: '6px 12px',
              borderRadius: 'var(--radius-sm)',
              border: '1px solid var(--color-danger)',
              color: 'var(--color-danger)',
              background: 'transparent',
              whiteSpace: 'nowrap',
              cursor: isTunnelClientView ? 'not-allowed' : 'pointer',
            }}
          >{tr('重新初始化系统')}</button>
        </div>

        <div className="card animate-slide-up stagger-2" style={{ padding: 20, order: 1 }}>
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 12 }}>{tr('管理员登录令牌')}</div>
          <code style={{ display: 'block', padding: '10px 14px', background: 'var(--color-bg-inset)', borderRadius: 'var(--radius-sm)', fontSize: 13, fontFamily: 'var(--font-mono)', color: 'var(--color-text-secondary)', border: '1px solid var(--color-border-light)', marginBottom: 12 }}>
            {maskedToken || '****'}
          </code>
          <button onClick={() => setShowChangeKey(true)} className="btn btn-primary" disabled={isTunnelClientView} title={isTunnelClientView ? tr('公网隧道访问时不可修改') : undefined}>{tr('修改登录令牌')}</button>
          <ChangeKeyModal
            open={showChangeKey}
            onClose={() => {
              setShowChangeKey(false);
              api.getAuthInfo().then((r: any) => setMaskedToken(r.masked || '****')).catch(() => { });
            }}
          />
        </div>

        <div className="card animate-slide-up stagger-2" style={{ padding: 20, order: 2 }} data-settings-card="public-tunnel">
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 8 }}>{tr('公网隧道访问')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 12, lineHeight: 1.6 }}>
            {tr('对应仪表盘「创建隧道」。默认公网只允许 API；开启后才可通过隧道 URL 打开控制台（仍需管理员登录令牌）。')}
            {isTunnelClientView ? tr(' 当前为公网隧道访问，此开关已锁定。') : ''}
          </div>
          <label style={{
            display: 'flex',
            alignItems: 'flex-start',
            justifyContent: 'space-between',
            gap: 12,
            padding: '12px 14px',
            borderRadius: 'var(--radius-sm)',
            border: '1px solid var(--color-border-light)',
            background: 'var(--color-bg-inset)',
            cursor: isTunnelClientView ? 'not-allowed' : 'pointer',
            opacity: isTunnelClientView ? 0.55 : 1,
          }}>
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 13, fontWeight: 600, color: 'var(--color-text-primary)' }}>{tr('允许通过隧道访问控制台')}</div>
              <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginTop: 4, lineHeight: 1.45 }}>{tr('关闭：仅 /v1/* API ｜ 开启：控制台 + 管理 API')}</div>
            </div>
            <input
              type="checkbox"
              checked={!!runtime.tunnelDashboardAccess}
              disabled={isTunnelClientView}
              onChange={async (e) => {
                if (isTunnelClientView) {
                  toast.error(tr('通过公网隧道时不允许修改该选项'));
                  return;
                }
                const next = e.target.checked;
                setRuntime((prev) => ({ ...prev, tunnelDashboardAccess: next }));
                try {
                  await api.setTunnelDashboardAccess(next);
                  toast.success(next ? tr('已允许隧道访问控制台') : tr('已限制隧道仅 API 访问'));
                } catch (err) {
                  const errMessage = err instanceof Error ? err.message : String(err);
                  setRuntime((prev) => ({ ...prev, tunnelDashboardAccess: !next }));
                  toast.error(errMessage || tr('更新失败'));
                }
              }}
              style={{ width: 16, height: 16, marginTop: 2, flexShrink: 0 }}
            />
          </label>
        </div>

        <div className="card animate-slide-up stagger-2" style={{ padding: 20, order: 3, gridColumn: '1 / -1' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, marginBottom: 12 }}>
            <div style={{ fontWeight: 600, fontSize: 14 }}>{tr('定时任务')}</div>
            <button
              onClick={triggerScheduleCheckin}
              disabled={testingCheckin}
              className="btn btn-ghost"
              style={{ border: '1px solid var(--color-border)', whiteSpace: 'nowrap', flexShrink: 0 }}
            >
              {testingCheckin ? tr('触发中...') : tr('测试一次签到')}
            </button>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : 'minmax(140px, 180px) minmax(140px, 180px)', gap: 12, marginBottom: 12 }}>
            <div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('签到方式')}</div>
              <ModernSelect
                value={runtime.checkinScheduleMode}
                onChange={(value) => setRuntime((prev) => ({
                  ...prev,
                  checkinScheduleMode: value === 'interval' ? 'interval' : 'cron',
                }))}
                options={CHECKIN_SCHEDULE_MODE_OPTIONS.map((item) => ({ ...item }))}
              />
            </div>
            <div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>
                {tr('签到间隔')}{runtime.checkinScheduleMode !== 'interval' && (
                  <span style={{ color: 'var(--color-text-muted)', opacity: 0.75 }}>{tr('（间隔方式可用）')}</span>
                )}
              </div>
              <ModernSelect
                value={String(runtime.checkinIntervalHours)}
                onChange={(value) => setRuntime((prev) => ({
                  ...prev,
                  checkinIntervalHours: Math.min(24, Math.max(1, Math.trunc(Number(value) || 1))),
                }))}
                disabled={runtime.checkinScheduleMode !== 'interval'}
                options={CHECKIN_INTERVAL_OPTIONS}
              />
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
            <div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('签到 Cron')}</div>
              <input
                value={runtime.checkinCron}
                onChange={(e) => setRuntime((prev) => ({ ...prev, checkinCron: e.target.value }))}
                style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                disabled={runtime.checkinScheduleMode !== 'cron'}
              />
            </div>
            <div>
              <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('余额刷新 Cron')}</div>
              <input
                value={runtime.balanceRefreshCron}
                onChange={(e) => setRuntime((prev) => ({ ...prev, balanceRefreshCron: e.target.value }))}
                style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
              />
            </div>
          </div>
          <div
            style={{
              marginTop: 16,
              paddingTop: 16,
              borderTop: '1px solid var(--color-border-light)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 4 }}>
              <span style={{ fontWeight: 600, fontSize: 13, color: 'var(--color-text-primary)' }}>{tr('Turnstile 过盾求解器')}</span>
              <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12, color: 'var(--color-text-secondary)', cursor: 'pointer' }}>
                <input
                  type="checkbox"
                  checked={runtime.turnstileSolverEnabled}
                  onChange={(e) => setRuntime((prev) => ({ ...prev, turnstileSolverEnabled: e.target.checked }))}
                  style={{ width: 16, height: 16, marginTop: 0, flexShrink: 0 }}
                />
                {tr('启用')}
              </label>
            </div>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 10, lineHeight: 1.45 }}>{tr('自动签到被站点 Turnstile 校验拦截时，实时调用求解器获取 token 后重放签到。 默认关闭，未配置时签到行为与历史版本完全一致。')}</div>
            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : 'minmax(220px, 1fr) minmax(160px, 180px)', gap: 12 }}>
              <div>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('求解器地址')}</div>
                <input
                  value={runtime.turnstileSolverBaseUrl}
                  onChange={(e) => setRuntime((prev) => ({ ...prev, turnstileSolverBaseUrl: e.target.value }))}
                  placeholder={tr('http://127.0.0.1:5091（自建求解器）')}
                  style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                  disabled={!runtime.turnstileSolverEnabled}
                />
              </div>
              <div>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('API Key（可留空）')}</div>
                <input
                  type="password"
                  value={turnstileSolverApiKeyDraft}
                  onChange={(e) => setTurnstileSolverApiKeyDraft(e.target.value)}
                  placeholder={runtime.turnstileSolverApiKeyMasked || (runtime.turnstileSolverEnabled ? tr('自建求解器可留空') : '')}
                  autoComplete="off"
                  style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                  disabled={!runtime.turnstileSolverEnabled}
                />
              </div>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : 'minmax(220px, 1fr) minmax(160px, 180px)', gap: 12, marginTop: 12 }}>
              <div>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('求解超时（秒）')}</div>
                <input
                  type="number"
                  value={runtime.turnstileSolverTimeoutSeconds}
                  onChange={(e) => setRuntime((prev) => ({ ...prev, turnstileSolverTimeoutSeconds: Math.min(180, Math.max(15, Math.trunc(Number(e.target.value) || 60))) }))}
                  style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                  disabled={!runtime.turnstileSolverEnabled}
                />
              </div>
              <div style={{ display: 'flex', alignItems: 'flex-end', paddingBottom: 2 }}>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.45 }}>{tr('云端求解服务需填 API Key；自建求解器（如 turnstile-solver）通常无需鉴权，留空即可。')}</div>
              </div>
            </div>
          </div>
          <div
            style={{
              marginTop: 16,
              paddingTop: 16,
              borderTop: '1px solid var(--color-border-light)',
              display: 'grid',
              gap: 12,
            }}
          >
            <div style={{ fontWeight: 600, fontSize: 13 }}>{tr('自动清理日志')}</div>
            <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 160px', gap: 12 }}>
              <div>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('清理 Cron')}</div>
                <input
                  value={runtime.logCleanupCron}
                  onChange={(e) => setRuntime((prev) => ({ ...prev, logCleanupCron: e.target.value }))}
                  style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                />
              </div>
              <div>
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('保留天数')}</div>
                <input
                  type="number"
                  min={1}
                  value={runtime.logCleanupRetentionDays}
                  onChange={(e) => setRuntime((prev) => {
                    const nextValue = Number(e.target.value);
                    return {
                      ...prev,
                      logCleanupRetentionDays: Number.isFinite(nextValue) && nextValue >= 1
                        ? Math.trunc(nextValue)
                        : prev.logCleanupRetentionDays,
                    };
                  })}
                  style={inputStyle}
                />
              </div>
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16 }}>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--color-text-secondary)' }}>
                <input
                  type="checkbox"
                  checked={runtime.logCleanupUsageLogsEnabled}
                  onChange={(e) => setRuntime((prev) => ({ ...prev, logCleanupUsageLogsEnabled: e.target.checked }))}
                />{tr('清理使用日志')}</label>
              <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--color-text-secondary)' }}>
                <input
                  type="checkbox"
                  checked={runtime.logCleanupProgramLogsEnabled}
                  onChange={(e) => setRuntime((prev) => ({ ...prev, logCleanupProgramLogsEnabled: e.target.checked }))}
                />{tr('清理程序日志')}</label>
            </div>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6 }}>{tr('默认每天早上 6 点执行。按每次定时任务执行时间，清理早于“保留天数”的日志；两个选项都不勾选时不会实际删除日志。')}</div>
          </div>
          <div style={{ marginTop: 12 }}>
            <button onClick={saveSchedule} disabled={savingSchedule} className="btn btn-primary">
              {savingSchedule ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存定时任务')}
            </button>
          </div>
        </div>

        <div className="card animate-slide-up stagger-5" style={{ padding: 20, order: 4 }}>
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 8 }}>{tr('代理失败判定')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 12 }}>{tr('命中任一关键词或空内容时判定失败，可触发重试。')}</div>
          <textarea
            value={proxyErrorKeywordsText}
            onChange={(e) => setProxyErrorKeywordsText(e.target.value)}
            placeholder={tr('一行一个关键词，或逗号分隔')}
            style={{
              ...inputStyle,
              fontFamily: 'var(--font-mono)',
              minHeight: 96,
              resize: 'vertical',
              marginBottom: 12,
            }}
          />
          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: 'var(--color-text-secondary)', marginBottom: 12 }}>
            <input
              type="checkbox"
              checked={runtime.proxyEmptyContentFailEnabled}
              onChange={(e) => setRuntime((prev) => ({ ...prev, proxyEmptyContentFailEnabled: e.target.checked }))}
            />
            {tr('空内容（completion=0，即使 prompt 有 token 也算）判定失败')}
          </label>
          <div>
            <button onClick={saveProxyFailureRules} disabled={savingProxyFailureRules} className="btn btn-primary">
              {savingProxyFailureRules ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存失败规则')}
            </button>
          </div>
        </div>

        <div className="card animate-slide-up stagger-7" style={{ ...settingsModernCardStyle, order: 7, gridColumn: '1 / -1' }} data-settings-card="payload-rules">
          <div style={settingsModernHeaderStyle}>
            <div style={settingsModernTitleBlockStyle}>
              <div style={settingsModernTitleStyle}>{tr('Payload 规则')}</div>
              <div style={settingsModernDescriptionStyle}>
                {tr('对匹配模型的上游请求做默认注入、强制覆盖或字段过滤。规则结构参考 CPA 的 payload 配置，常见场景可直接注入')}
                {' '}
                <code style={{ fontFamily: 'var(--font-mono)' }}>reasoning.effort</code>
                {' '}
                {tr('之类的参数。')}
              </div>
            </div>
            <div style={settingsModernPillRowStyle}>
              <span style={getSettingsPillStyle(configuredPayloadRuleCount > 0 ? 'primary' : 'neutral')}>
                {configuredPayloadRuleCount > 0 ? `已配置 ${configuredPayloadRuleCount} 条` : tr('未配置')}
              </span>
              <span style={getSettingsPillStyle(payloadAdvancedDirty ? 'warning' : 'neutral')}>
                {payloadAdvancedDirty ? tr('高级 JSON 待同步/保存') : tr('保存后立即生效')}
              </span>
            </div>
          </div>
          <div style={settingsModernFieldCardStyle}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap' }}>
              <div style={{ display: 'grid', gap: 6, minWidth: 0 }}>
                <div style={settingsModernFieldLabelStyle}>{tr('常用预设')}</div>
                <div style={settingsModernFieldHintStyle}>{tr('先用预设快速填充，再通过下面的可视化规则编辑器细调。复杂场景仍可回退到高级 JSON。')}</div>
              </div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <button
                  type="button"
                  className="btn btn-ghost btn-outline"
                  onClick={applyCodexDefaultHighReasoningPreset}
                >{tr('Codex 默认高推理')}</button>
                <button
                  type="button"
                  className="btn btn-ghost btn-outline"
                  onClick={addPayloadVisualRule}
                >{tr('新增规则')}</button>
                <button
                  type="button"
                  className="btn btn-ghost btn-outline"
                  onClick={() => setShowPayloadRulesEditor((prev) => !prev)}
                >
                  {showPayloadRulesEditor ? tr('收起高级 JSON 编辑') : tr('展开高级 JSON 编辑')}
                </button>
              </div>
            </div>
          </div>
          {payloadVisualRules.length <= 0 ? (
            <div style={settingsModernFieldCardStyle}>
              <div style={settingsModernFieldLabelStyle}>{tr('还没有可视化规则')}</div>
              <div style={settingsModernFieldHintStyle}>{tr('可以先点上面的预设，也可以直接新增一条规则：选择动作、协议、模型匹配、字段路径和值即可。')}</div>
            </div>
          ) : (
            <div style={{ display: 'grid', gap: 12 }}>
              {payloadVisualRules.map((rule, index) => (
                <div
                  key={rule.id}
                  style={settingsModernFieldCardStyle}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12 }}>
                    <div style={settingsModernFieldLabelStyle}>规则 {index + 1}</div>
                    <button
                      type="button"
                      className="btn btn-ghost"
                      style={{ border: '1px solid var(--color-border)', color: 'var(--color-danger)' }}
                      onClick={() => removePayloadVisualRule(rule.id)}
                    >{tr('删除')}</button>
                  </div>
                  <ResponsiveFormGrid columns={2}>
                    <div>
                      <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('动作')}</div>
                      <ModernSelect
                        size="sm"
                        data-testid={`payload-rule-action-${index + 1}`}
                        value={rule.action}
                        onChange={(value) => updatePayloadVisualRule(rule.id, { action: value as PayloadRuleAction })}
                        options={PAYLOAD_RULE_ACTION_OPTIONS}
                        placeholder={tr('选择动作')}
                      />
                    </div>
                    <div>
                      <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('协议')}</div>
                      <ModernSelect
                        size="sm"
                        data-testid={`payload-rule-protocol-${index + 1}`}
                        value={rule.protocol}
                        onChange={(value) => updatePayloadVisualRule(rule.id, { protocol: String(value || '') })}
                        options={PAYLOAD_RULE_PROTOCOL_OPTIONS}
                        placeholder={tr('全部协议')}
                      />
                    </div>
                    <div>
                      <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('模型匹配')}</div>
                      <input
                        type="text"
                        aria-label={`Payload 规则可视化模型 ${index + 1}`}
                        value={rule.modelPattern}
                        onChange={(e) => updatePayloadVisualRule(rule.id, { modelPattern: e.target.value })}
                        placeholder={tr('例如 gpt-*')}
                        style={inputStyle}
                      />
                    </div>
                    <div>
                      <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('字段路径')}</div>
                      <input
                        type="text"
                        aria-label={`Payload 规则可视化路径 ${index + 1}`}
                        value={rule.path}
                        onChange={(e) => updatePayloadVisualRule(rule.id, { path: e.target.value })}
                        placeholder={tr('例如 reasoning.effort')}
                        style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                      />
                    </div>
                  </ResponsiveFormGrid>
                  {rule.action === 'filter' ? (
                    <div style={settingsModernFieldHintStyle}>{tr('删除字段规则不需要填写值，命中后会从请求中移除这条路径。')}</div>
                  ) : (
                    <div style={{ display: 'grid', gap: 8 }}>
                      {(rule.action === 'default' || rule.action === 'override') && (
                        <div style={{ width: isMobile ? '100%' : 180 }}>
                          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('值类型')}</div>
                          <ModernSelect
                            size="sm"
                            data-testid={`payload-rule-value-mode-${index + 1}`}
                            value={rule.valueMode}
                            onChange={(value) => updatePayloadVisualRule(rule.id, {
                              valueMode: value as VisualPayloadRuleValueMode,
                              value: value === 'json' && rule.valueMode !== 'json'
                                ? (rule.value ? JSON.stringify(rule.value) : '')
                                : rule.value,
                            })}
                            options={PAYLOAD_RULE_VALUE_MODE_OPTIONS}
                            placeholder={tr('值类型')}
                          />
                        </div>
                      )}
                      <div>
                        <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>
                          {rule.action === 'default-raw' || rule.action === 'override-raw'
                            ? tr('原始 JSON 值')
                            : (rule.valueMode === 'json' ? tr('JSON 值') : tr('文本值'))}
                        </div>
                        {(rule.action === 'default-raw' || rule.action === 'override-raw' || rule.valueMode === 'json') ? (
                          <textarea
                            aria-label={`Payload 规则可视化值 ${index + 1}`}
                            value={rule.value}
                            onChange={(e) => updatePayloadVisualRule(rule.id, { value: e.target.value })}
                            placeholder={rule.action === 'default-raw' || rule.action === 'override-raw'
                              ? '{"type":"json_schema"}'
                              : '{"effort":"high"}'}
                            rows={3}
                            style={{
                              ...inputStyle,
                              minHeight: 88,
                              fontFamily: 'var(--font-mono)',
                              lineHeight: 1.6,
                              resize: 'vertical',
                            }}
                          />
                        ) : (
                          <input
                            type="text"
                            aria-label={`Payload 规则可视化值 ${index + 1}`}
                            value={rule.value}
                            onChange={(e) => updatePayloadVisualRule(rule.id, { value: e.target.value })}
                            placeholder={tr('例如 high')}
                            style={inputStyle}
                          />
                        )}
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
          <div className={`anim-collapse ${showPayloadRulesEditor ? 'is-open' : ''}`.trim()}>
            <div className="anim-collapse-inner" style={{ paddingTop: 2 }}>
              <div style={settingsModernFieldCardStyle}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
                  <div style={{ display: 'grid', gap: 6 }}>
                    <div style={settingsModernFieldLabelStyle}>{tr('高级 JSON 编辑')}</div>
                    <div style={settingsModernFieldHintStyle}>{tr('适合直接粘贴 CPA 风格规则。手动改完后，可点击“同步到可视化规则”回到上面的低门槛编辑器。')}</div>
                  </div>
                  <button
                    type="button"
                    className="btn btn-ghost btn-outline"
                    onClick={syncVisualRulesFromAdvancedJson}
                  >{tr('同步到可视化规则')}</button>
                </div>
              </div>
              <ResponsiveFormGrid columns={2}>
                {PAYLOAD_RULES_EDITOR_SECTIONS.map((section) => (
                  <div key={section.key} style={settingsModernFieldCardStyle}>
                    <div style={settingsModernFieldLabelStyle}>{section.title}</div>
                    <div style={settingsModernFieldHintStyle}>{section.description}</div>
                    <textarea
                      aria-label={`Payload 规则 ${section.key}`}
                      value={payloadRuleDrafts[section.key]}
                      onChange={(e) => {
                        const nextValue = e.target.value;
                        setPayloadRuleDrafts((prev) => ({
                          ...prev,
                          [section.key]: nextValue,
                        }));
                        setPayloadAdvancedDirty(true);
                      }}
                      placeholder={section.placeholder}
                      rows={6}
                      style={{
                        ...inputStyle,
                        minHeight: 144,
                        fontFamily: 'var(--font-mono)',
                        lineHeight: 1.6,
                        resize: 'vertical',
                      }}
                    />
                  </div>
                ))}
              </ResponsiveFormGrid>
            </div>
          </div>
          <div style={settingsModernActionsStyle}>
            <button onClick={savePayloadRules} disabled={savingPayloadRules} className="btn btn-primary">
              {savingPayloadRules ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存 Payload 规则')}
            </button>
          </div>
        </div>

        <div className="card animate-slide-up stagger-4" style={{ ...settingsModernCardStyle, order: 6, gridColumn: '1 / -1' }} data-settings-card="proxy-transport">
          <div style={settingsModernHeaderStyle}>
            <div style={settingsModernTitleBlockStyle}>
              <div style={settingsModernTitleStyle}>{tr('上游传输、上下文路由与会话并发')}</div>
              <div style={settingsModernDescriptionStyle}>{tr('上游一律 HTTP 优先。这里管三件事：流式请求是否索引用量帧、Compact 不支持时是否回退普通 Responses、以及按请求大小过滤候选站点与按会话限制通道并发。')}</div>
            </div>
            <div style={settingsModernPillRowStyle}>
              <span style={getSettingsPillStyle('neutral')}>
                {proxyTransportQueueLabel}
              </span>
            </div>
          </div>
          <label style={settingsModernToggleStyle}>
            <div style={settingsModernToggleCopyStyle}>
              <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--color-text-secondary)' }}>{tr('Compact 明确不支持时回退到普通 Responses')}</span>
              <span style={{ fontSize: 12, lineHeight: 1.7, color: 'var(--color-text-muted)' }}>{tr('仅对 `/v1/responses/compact` 生效。当上游明确返回 compact 不支持时，允许自动回退到普通 `/responses`。')}</span>
            </div>
            <input
              type="checkbox"
              checked={runtime.responsesCompactFallbackToResponsesEnabled}
              onChange={(e) => setRuntime((prev) => ({ ...prev, responsesCompactFallbackToResponsesEnabled: e.target.checked }))}
              style={{ width: 16, height: 16, marginTop: 2, flexShrink: 0 }}
            />
          </label>
          <label style={settingsModernToggleStyle}>
            <div style={settingsModernToggleCopyStyle}>
              <span style={{ fontSize: 13, fontWeight: 600, color: 'var(--color-text-secondary)' }}>{tr('流式请求索引用量帧（stream_options.include_usage）')}</span>
              <span style={{ fontSize: 12, lineHeight: 1.7, color: 'var(--color-text-muted)' }}>{tr('开启后，metapi 会在发往 OpenAI 兼容上游的流式请求中附带 include_usage，让上游在流式结束时返回用量，用于使用日志的 token 统计；关闭后部分站点的流式请求将记录不到 token。')}</span>
            </div>
            <input
              type="checkbox"
              checked={runtime.streamIncludeUsageEnabled}
              onChange={(e) => setRuntime((prev) => ({ ...prev, streamIncludeUsageEnabled: e.target.checked }))}
              style={{ width: 16, height: 16, marginTop: 2, flexShrink: 0 }}
            />
          </label>
          <div style={{ ...settingsModernGroupTitleStyle, marginTop: 4 }}>{tr('上下文感知路由')}</div>
          <div style={settingsModernFieldCardStyle}>
            <div style={settingsModernFieldLabelStyle}>{tr('过滤策略')}</div>
            <select
              value={runtime.contextAwareRouting}
              onChange={(e) => {
                const nextValue = e.target.value;
                if (nextValue !== 'off' && nextValue !== 'exclude_known' && nextValue !== 'strict') return;
                setRuntime((prev) => ({ ...prev, contextAwareRouting: nextValue }));
              }}
              style={inputStyle}
            >
              <option value="exclude_known">{tr('仅排除已知不足（推荐）')}</option>
              <option value="strict">{tr('严格：只用已知足够')}</option>
              <option value="off">{tr('关闭')}</option>
            </select>
            <div style={settingsModernFieldHintStyle}>{tr('按请求大小（输入估算 + 输出预算 + 余量）过滤候选站点：站点已知上下文不足时不再选中；未知站点保留，首次超限失败自动学习真实上限并在下次跳过。')}</div>
          </div>
          <ResponsiveFormGrid columns={2}>
            <div style={settingsModernFieldCardStyle}>
              <div style={settingsModernFieldLabelStyle}>{tr('上下文安全余量（%）')}</div>
              <input
                type="number"
                min={0}
                max={50}
                value={runtime.contextRoutingMarginPct}
                onChange={(e) => {
                  const nextValue = Number(e.target.value);
                  setRuntime((prev) => ({
                    ...prev,
                    contextRoutingMarginPct: Number.isFinite(nextValue) && nextValue >= 0 && nextValue <= 50
                      ? nextValue
                      : prev.contextRoutingMarginPct,
                  }));
                }}
                style={inputStyle}
              />
              <div style={settingsModernFieldHintStyle}>{tr('在「输入 + 输出预算」上附加的安全系数，吸收估算误差。')}</div>
            </div>
            <div style={settingsModernFieldCardStyle}>
              <div style={settingsModernFieldLabelStyle}>{tr('默认输出预算（tokens）')}</div>
              <input
                type="number"
                min={0}
                step={1024}
                value={runtime.contextRoutingDefaultOutputTokens}
                onChange={(e) => {
                  const nextValue = Number(e.target.value);
                  setRuntime((prev) => ({
                    ...prev,
                    contextRoutingDefaultOutputTokens: Number.isFinite(nextValue) && nextValue >= 0
                      ? Math.trunc(nextValue)
                      : prev.contextRoutingDefaultOutputTokens,
                  }));
                }}
                style={inputStyle}
              />
              <div style={settingsModernFieldHintStyle}>{tr('请求未携带 max_tokens 时，按此预算计入上下文需求。')}</div>
            </div>
          </ResponsiveFormGrid>
          <div style={{ ...settingsModernGroupTitleStyle, marginTop: 4 }}>{tr('会话并发')}</div>
          <ResponsiveFormGrid columns={2}>
            <div style={settingsModernFieldCardStyle}>
              <div style={settingsModernFieldLabelStyle}>{tr('会话通道并发上限')}</div>
              <input
                type="number"
                min={0}
                value={runtime.proxySessionChannelConcurrencyLimit}
                onChange={(e) => {
                  const nextValue = Number(e.target.value);
                  setRuntime((prev) => ({
                    ...prev,
                    proxySessionChannelConcurrencyLimit: Number.isFinite(nextValue) && nextValue >= 0
                      ? Math.trunc(nextValue)
                      : prev.proxySessionChannelConcurrencyLimit,
                  }));
                }}
                style={inputStyle}
              />
              <div style={settingsModernFieldHintStyle}>{tr('只作用于能识别稳定 `session_id` 的会话型请求；普通请求不会进入这组 lease 池。')}</div>
            </div>
            <div style={settingsModernFieldCardStyle}>
              <div style={settingsModernFieldLabelStyle}>{tr('排队等待时间（毫秒）')}</div>
              <input
                type="number"
                min={0}
                step={100}
                value={runtime.proxySessionChannelQueueWaitMs}
                onChange={(e) => {
                  const nextValue = Number(e.target.value);
                  setRuntime((prev) => ({
                    ...prev,
                    proxySessionChannelQueueWaitMs: Number.isFinite(nextValue) && nextValue >= 0
                      ? Math.trunc(nextValue)
                      : prev.proxySessionChannelQueueWaitMs,
                  }));
                }}
                style={inputStyle}
              />
              <div style={settingsModernFieldHintStyle}>{tr('超过该时间仍拿不到会话通道时，本次请求会直接放弃排队，避免长期挂起。')}</div>
            </div>
          </ResponsiveFormGrid>
          <div style={settingsModernActionsStyle}>
            <button onClick={saveProxyTransportSettings} disabled={savingProxyTransport} className="btn btn-primary">
              {savingProxyTransport ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存传输与并发')}
            </button>
          </div>
        </div>
        <div className="card animate-slide-up stagger-8" style={{ ...settingsModernCardStyle, order: 8, gridColumn: '1 / -1' }} data-settings-card="routing-strategy">
          <div style={settingsModernHeaderStyle}>
            <div style={settingsModernTitleBlockStyle}>
              <div style={settingsModernTitleStyle}>{tr('路由策略')}</div>
              <div style={settingsModernDescriptionStyle}>{tr('先选择预设策略，只有需要精调时再展开高级参数。')}</div>
            </div>
          </div>
          <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : 'minmax(0, 1fr) minmax(0, 1fr)', gap: isMobile ? 12 : 28, alignItems: 'start' }}>
          <div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('全局路由策略（所有路由统一生效）')}</div>
            <ModernSelect
              value={runtime.defaultRoutingStrategy || 'weighted'}
              onChange={(nextValue) => {
                setRuntime((prev) => ({
                  ...prev,
                  defaultRoutingStrategy: nextValue,
                }));
              }}
              options={[
                { value: 'weighted', label: tr('权重随机') },
                { value: 'round_robin', label: tr('轮询') },
                { value: 'stable_first', label: tr('稳定优先') },
              ]}
              placeholder={tr('选择路由策略')}
            />
            <div style={{ fontSize: 11, lineHeight: 1.45, color: 'var(--color-text-muted)', marginTop: 6 }}>{tr('轮询：公平轮转，最久未选中的通道优先；稳定优先：按近期成功率加权，低成功率站点每 24 次请求灰度试探一次。')}</div>
          </div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('路由探测率（跳过亲和性，直接走加权随机）')}</div>
            <input
              type="number"
              min={0}
              max={1}
              step={0.01}
              aria-label={tr('路由探测率')}
              value={runtime.proxyRouteProbeRate}
              onChange={(e) => {
                const nextValue = Number(e.target.value);
                setRuntime((prev) => ({
                  ...prev,
                  proxyRouteProbeRate: Number.isFinite(nextValue)
                    ? Math.min(1, Math.max(0, nextValue))
                    : prev.proxyRouteProbeRate,
                }));
              }}
              style={inputStyle}
            />
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7, marginTop: 6 }}>{tr('默认 0.15（15%）。首次请求有一定概率跳过会话粘性和上次成功记录，直接进入加权均衡选路。设为 0 关闭探测、1 每次都探测。')}</div>
          </div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('首字超时上限（无首包 / 首 token）')}</div>
            <input
              type="number"
              min={0}
              step={1}
              aria-label={tr('首字超时秒数')}
              value={runtime.proxyFirstByteTimeoutSec}
              onChange={(e) => {
                const nextValue = Number(e.target.value);
                setRuntime((prev) => ({
                  ...prev,
                  proxyFirstByteTimeoutSec: Number.isFinite(nextValue) && nextValue >= 0
                    ? Math.trunc(nextValue)
                    : prev.proxyFirstByteTimeoutSec,
                }));
              }}
              style={inputStyle}
            />
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7, marginTop: 6 }}>{tr('这是上限，不是固定等待：实际窗口按站点近期首字速度自适应，不会超过该值；无历史样本时按该值等待。`0` 表示关闭。')}</div>
          </div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('首字窗口下限')}</div>
            <input
              type="number"
              min={0}
              step={1}
              aria-label={tr('首字窗口下限秒数')}
              value={runtime.proxyFirstByteWindowFloorSec}
              onChange={(e) => {
                const nextValue = Number(e.target.value);
                setRuntime((prev) => ({
                  ...prev,
                  proxyFirstByteWindowFloorSec: Number.isFinite(nextValue) && nextValue >= 0
                    ? Math.trunc(nextValue)
                    : prev.proxyFirstByteWindowFloorSec,
                }));
              }}
              style={inputStyle}
            />
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7, marginTop: 6 }}>{tr('自适应窗口不会低于该值。推理模型的首字常在 10-20 秒，下限太低会把它们的正常回答当作超时。默认 30 秒；`0` 表示不设下限。')}</div>
          </div>
          </div>
          <div>
          <div style={{ marginBottom: 12, maxWidth: 280 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('无实测/配置/目录价时默认单价')}</div>
            <input
              type="number"
              min={0.000001}
              step={0.000001}
              value={runtime.routingFallbackUnitCost}
              onChange={(e) => {
                const nextValue = Number(e.target.value);
                setRuntime((prev) => ({
                  ...prev,
                  routingFallbackUnitCost: Number.isFinite(nextValue) && nextValue > 0 ? nextValue : prev.routingFallbackUnitCost,
                }));
              }}
              style={inputStyle}
            />
          </div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('普通失败冷却上限')}</div>
            <div style={{ display: 'flex', gap: 10, alignItems: 'stretch', flexWrap: 'wrap' }}>
              <input
                type="number"
                aria-label={tr('路由失败冷却上限数值')}
                min={1}
                step={1}
                value={runtime.routeFailureCooldownMaxValue}
                onChange={(e) => {
                  const nextValue = Number(e.target.value);
                  setRuntime((prev) => ({
                    ...prev,
                    routeFailureCooldownMaxValue: Number.isFinite(nextValue) && nextValue > 0
                      ? Math.max(1, Math.trunc(nextValue))
                      : prev.routeFailureCooldownMaxValue,
                  }));
                }}
                style={{ ...inputStyle, flex: '1 1 180px', marginBottom: 0 }}
              />
              <div style={{ width: 132, minWidth: 132 }}>
                <ModernSelect
                  value={runtime.routeFailureCooldownMaxUnit}
                  onChange={(nextValue) => {
                    setRuntime((prev) => ({
                      ...prev,
                      routeFailureCooldownMaxUnit: nextValue as RouteCooldownUnit,
                    }));
                  }}
                  options={ROUTE_COOLDOWN_UNIT_OPTIONS.map((option) => ({
                    value: option.value,
                    label: option.label,
                  }))}
                  placeholder={tr('选择单位')}
                />
              </div>
            </div>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginTop: 6, lineHeight: 1.6 }}>{tr('支持秒、分钟、小时、天。只封顶普通失败与轮询分级冷却；429 限额类冷却仍优先遵循上游 reset 提示，避免过早重试。')}</div>
          </div>
          <div style={{ marginBottom: 12 }}>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('并发分散路由（并发请求避开占用中的通道）')}</div>
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={runtime.proxyConcurrencySpreadEnabled !== false}
                onChange={(e) => setRuntime((prev) => ({
                  ...prev,
                  proxyConcurrencySpreadEnabled: e.target.checked,
                }))}
                style={{ width: 15, height: 15, accentColor: 'var(--color-primary)' }}
              />{tr('并发大于 1 时，第二路请求改挑空闲的另一条通道（不同站点优先）')}</label>
            <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7, marginTop: 6 }}>{tr('默认开启。粘性/上次成功通道正在服务请求时，第二路并发改走空闲候选，避免单站点瞬时 RPM 过高；并发为 1 时行为完全不变。')}</div>
          </div>
          <label style={{ display: 'flex', alignItems: 'flex-start', gap: 10, marginBottom: 12, cursor: 'pointer' }}>
            <input
              type="checkbox"
              checked={runtime.disableCrossProtocolFallback}
              onChange={(e) => setRuntime((prev) => ({
                ...prev,
                disableCrossProtocolFallback: e.target.checked,
              }))}
              style={{ marginTop: 2 }}
            />
            <span>
              <span style={{ display: 'block', fontSize: 13, fontWeight: 600, color: 'var(--color-text-primary)' }}>{tr('失败时不尝试其他协议')}</span>
              <span style={{ display: 'block', fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.7 }}>{tr('仅影响 chat / messages / responses 之间的协议切换；不会关闭同协议兼容重试、OAuth 刷新或通道级重试。')}</span>
            </span>
          </label>
          </div>
          </div>

          <div className={`anim-collapse ${showAdvancedRouting ? 'is-open' : ''}`.trim()}>
            <div className="anim-collapse-inner" style={{ paddingTop: 2 }}>
              <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12 }}>
              {([
                ['baseWeightFactor', tr('基础权重因子')],
                ['valueScoreFactor', tr('价值分因子')],
                ['costWeight', tr('成本权重')],
                ['balanceWeight', tr('余额权重')],
                ['usageWeight', tr('使用频次权重')],
              ] as Array<[keyof RoutingWeights, string]>).map(([key, label]) => (
                <div key={key}>
                  <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{label}</div>
                  <input
                    type="number"
                    min={0}
                    step={0.1}
                    value={runtime.routingWeights[key]}
                    onChange={(e) => {
                      const v = Number(e.target.value);
                      setRuntime((prev) => ({
                        ...prev,
                        routingWeights: {
                          ...prev.routingWeights,
                          [key]: Number.isFinite(v) ? v : 0,
                        },
                      }));
                    }}
                    style={inputStyle}
                  />
                </div>
              ))}
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 12, marginTop: 12 }}>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('概率保底下限（0.03-0.15）')}</div>
                  <input
                    type="number"
                    min={0.03}
                    max={0.15}
                    step={0.01}
                    aria-label={tr('概率保底下限')}
                    value={runtime.routeProbabilityFloor ?? 0.05}
                    onChange={(e) => {
                      const v = Number(e.target.value);
                      setRuntime((prev) => ({
                        ...prev,
                        routeProbabilityFloor: Number.isFinite(v)
                          ? Math.min(0.15, Math.max(0.03, v))
                          : prev.routeProbabilityFloor,
                      }));
                    }}
                    style={inputStyle}
                  />
                  <div style={{ fontSize: 11, lineHeight: 1.45, color: 'var(--color-text-muted)', marginTop: 4 }}>{tr('每个健康候选通道至少保留的流量占比，新站/低分站借此获得真实调用机会；随成功率提升自动衰减。')}</div>
                </div>
                <div>
                  <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('quota 超限即时排除')}</div>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={runtime.routeQuotaExhaustionExclude !== false}
                      onChange={(e) => setRuntime((prev) => ({
                        ...prev,
                        routeQuotaExhaustionExclude: e.target.checked,
                      }))}
                      style={{ width: 15, height: 15, accentColor: 'var(--color-primary)' }}
                    />{tr('会话账号遇 402/余额不足时立即置余额为 0 并核实，恢复前不进路由')}</label>
                  <div style={{ fontSize: 11, lineHeight: 1.45, color: 'var(--color-text-muted)', marginTop: 4 }}>{tr('直连 API Key 不受影响（无法获取余额，默认 0 不视为耗尽）。')}</div>
                </div>
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', margin: '14px 0 12px' }}>
            <button
              onClick={() => applyRoutingPreset('balanced')}
              className="btn btn-ghost"
              style={{
                border: activeRoutingProfile === 'balanced' ? '1px solid var(--color-primary)' : '1px solid var(--color-border)',
                color: activeRoutingProfile === 'balanced' ? 'var(--color-primary)' : undefined,
              }}
            >{tr('均衡')}</button>
            <button
              onClick={() => applyRoutingPreset('stable')}
              className="btn btn-ghost"
              style={{
                border: activeRoutingProfile === 'stable' ? '1px solid var(--color-primary)' : '1px solid var(--color-border)',
                color: activeRoutingProfile === 'stable' ? 'var(--color-primary)' : undefined,
              }}
            >{tr('稳定优先')}</button>
            <button
              onClick={() => applyRoutingPreset('cost')}
              className="btn btn-ghost"
              style={{
                border: activeRoutingProfile === 'cost' ? '1px solid var(--color-primary)' : '1px solid var(--color-border)',
                color: activeRoutingProfile === 'cost' ? 'var(--color-primary)' : undefined,
              }}
            >{tr('成本优先')}</button>
            <button
              onClick={() => setShowAdvancedRouting((prev) => !prev)}
              className="btn btn-ghost btn-outline"
            >
              {showAdvancedRouting ? tr('收起高级参数') : tr('展开高级参数')}
            </button>
          </div>

          <div style={{ marginTop: 12 }}>
            <button onClick={saveRouting} disabled={savingRouting} className="btn btn-primary">
              {savingRouting ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存路由策略')}
            </button>
          </div>
        </div>

        <div className="card animate-slide-up stagger-8" style={{ padding: 20, order: 8 }}>
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 10 }}>{tr('数据库迁移（SQLite / MySQL / PostgreSQL）')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 12 }}>{tr('可先测试连接，再迁移数据；迁移完成后可保存为运行数据库配置（重启容器后生效）。')}</div>

          <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '180px 1fr', gap: 10, marginBottom: 10, alignItems: 'center' }}>
            <ModernSelect
              value={migrationDialect}
              onChange={(value) => setMigrationDialect(value as DbDialect)}
              options={[
                { value: 'postgres', label: 'PostgreSQL' },
                { value: 'mysql', label: 'MySQL' },
                { value: 'sqlite', label: 'SQLite' },
              ]}
            />
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 8 }}>
              {migrationDialect !== 'sqlite' && (
                <button
                  className="btn btn-ghost btn-outline"
                  onClick={() => setConnectionMode((prev) => (prev === 'shorthand' ? 'advanced' : 'shorthand'))}
                >
                  {connectionMode === 'shorthand' ? tr('高级输入连接串') : tr('使用半自动简写')}
                </button>
              )}
            </div>
          </div>

          {migrationDialect === 'sqlite' ? (
            <input
              value={migrationConnectionString}
              onChange={(e) => setMigrationConnectionString(e.target.value)}
              placeholder="./data/target.db or file:///abs/path.db"
              style={{ ...inputStyle, fontFamily: 'var(--font-mono)', marginBottom: 10 }}
            />
          ) : connectionMode === 'advanced' ? (
            <input
              value={migrationConnectionString}
              onChange={(e) => setMigrationConnectionString(e.target.value)}
              placeholder={migrationDialect === 'mysql'
                ? 'mysql://user:pass@host:3306/db'
                : 'postgres://user:pass@host:5432/db'}
              style={{ ...inputStyle, fontFamily: 'var(--font-mono)', marginBottom: 10 }}
            />
          ) : (
            <div style={{ marginBottom: 10 }}>
              <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr 1fr', gap: 10, marginBottom: 8 }}>
                <input
                  value={shorthandConnection.host}
                  onChange={(e) => setShorthandConnection((prev) => ({ ...prev, host: e.target.value }))}
                  placeholder="Host (required)"
                  style={inputStyle}
                />
                <input
                  value={shorthandConnection.user}
                  onChange={(e) => setShorthandConnection((prev) => ({ ...prev, user: e.target.value }))}
                  placeholder="User (required)"
                  style={inputStyle}
                />
                <input
                  value={shorthandConnection.password}
                  onChange={(e) => setShorthandConnection((prev) => ({ ...prev, password: e.target.value }))}
                  placeholder="Password (required)"
                  type="password"
                  style={inputStyle}
                />
              </div>
              <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
                <button
                  className="btn btn-ghost btn-outline"
                  onClick={() => setShowShorthandOptional((prev) => !prev)}
                >
                  {showShorthandOptional ? tr('收起端口/库名') : tr('展开端口/库名')}
                </button>
              </div>
              {showShorthandOptional && (
                <div style={{ display: 'grid', gridTemplateColumns: isMobile ? '1fr' : '1fr 1fr', gap: 10, marginBottom: 8 }}>
                  <input
                    value={shorthandConnection.port}
                    onChange={(e) => setShorthandConnection((prev) => ({ ...prev, port: e.target.value }))}
                    placeholder={getDialectDefaults(migrationDialect).port}
                    style={inputStyle}
                  />
                  <input
                    value={shorthandConnection.database}
                    onChange={(e) => setShorthandConnection((prev) => ({ ...prev, database: e.target.value }))}
                    placeholder={getDialectDefaults(migrationDialect).database}
                    style={inputStyle}
                  />
                </div>
              )}
              <code style={{ display: 'block', padding: '10px 14px', background: 'var(--color-bg-inset)', borderRadius: 'var(--radius-sm)', fontSize: 12, fontFamily: 'var(--font-mono)', color: 'var(--color-text-secondary)', border: '1px solid var(--color-border-light)' }}>
                {generatedConnectionString || 'Fill host/user/password to generate connection string'}
              </code>
            </div>
          )}

          {migrationDialect !== 'sqlite' && (
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, marginBottom: 12, fontSize: 12, color: 'var(--color-text-secondary)' }}>
              <input
                type="checkbox"
                checked={migrationSsl}
                onChange={(e) => setMigrationSsl(e.target.checked)}
                style={{ width: 14, height: 14, accentColor: 'var(--color-primary)' }}
              />{tr('启用 SSL/TLS 加密连接')}</label>
          )}

          <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, marginBottom: 12, fontSize: 12, color: 'var(--color-text-secondary)' }}>
            <input
              type="checkbox"
              checked={migrationOverwrite}
              onChange={(e) => setMigrationOverwrite(e.target.checked)}
              style={{ width: 14, height: 14, accentColor: 'var(--color-primary)' }}
            />{tr('允许覆盖目标数据库现有数据')}</label>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
            <button
              onClick={handleTestExternalDatabaseConnection}
              disabled={testingMigrationConnection || migratingDatabase || savingRuntimeDatabase}
              className="btn btn-ghost btn-outline"
            >
              {testingMigrationConnection ? <><span className="spinner spinner-sm" /> {tr('测试中...')}</> : tr('测试连接')}
            </button>
            <button
              onClick={handleMigrateToExternalDatabase}
              disabled={isTunnelClientView || migratingDatabase || testingMigrationConnection || savingRuntimeDatabase}
              title={isTunnelClientView ? tr('公网隧道访问时不可用，请在本机/内网控制台操作') : undefined}
              className="btn btn-primary"
            >
              {migratingDatabase ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('迁移中...')}</> : tr('开始迁移')}
            </button>
            <button
              onClick={handleSaveRuntimeDatabaseConfig}
              disabled={isTunnelClientView || savingRuntimeDatabase || migratingDatabase || testingMigrationConnection}
              title={isTunnelClientView ? tr('公网隧道访问时不可用，请在本机/内网控制台操作') : undefined}
              className="btn btn-ghost btn-outline"
            >
              {savingRuntimeDatabase ? <><span className="spinner spinner-sm" /> {tr('保存中...')}</> : tr('保存为运行数据库（重启后生效）')}
            </button>
          </div>

          {runtimeDatabaseState && (
            <div style={{ border: '1px solid var(--color-border-light)', borderRadius: 'var(--radius-sm)', padding: 10, fontSize: 12, color: 'var(--color-text-secondary)', lineHeight: 1.8, marginBottom: migrationSummary ? 12 : 0 }}>
              <div>{tr('当前运行：')}{runtimeDatabaseState.active.dialect}（{runtimeDatabaseState.active.connection || '(empty)' }）{runtimeDatabaseState.active.ssl && ' [SSL]'}</div>
              <div>
                {tr('已保存待生效：')}
                {runtimeDatabaseState.saved
                  ? ` ${runtimeDatabaseState.saved.dialect}（${runtimeDatabaseState.saved.connection}）${runtimeDatabaseState.saved.ssl ? ' [SSL]' : ''}`
                  : tr(' 未保存')}
              </div>
              {runtimeDatabaseState.restartRequired && (
                <div style={{ color: 'var(--color-warning)' }}>{tr('检测到待生效数据库配置，请重启容器使其生效。')}</div>
              )}
            </div>
          )}

          {migrationSummary && (
            <div style={{ border: '1px solid var(--color-border-light)', borderRadius: 'var(--radius-sm)', padding: 10, fontSize: 12, color: 'var(--color-text-secondary)', lineHeight: 1.8 }}>
              <div>目标：{migrationSummary.dialect}（{migrationSummary.connection}）</div>
              <div>版本：{migrationSummary.version}，时间：{new Date(migrationSummary.timestamp).toLocaleString()}</div>
              <div>迁移结果：站点 {migrationSummary.rows.sites} / 账号 {migrationSummary.rows.accounts} / 令牌 {migrationSummary.rows.accountTokens} / 路由 {migrationSummary.rows.tokenRoutes} / 通道 {migrationSummary.rows.routeChannels} / 设置 {migrationSummary.rows.settings}</div>
            </div>
          )}
        </div>

        <div style={{ order: 0, height: '100%', display: 'flex' }}><UpdateCenterSection /></div>

        <div className="card animate-slide-up stagger-7" style={{ padding: 20, order: 9 }}>
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 10 }}>{tr('会话与安全')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 12 }}>{tr('登录会话默认 12 小时自动过期。可选配置管理端 IP 白名单，支持每行一个 IP 或 IPv4 CIDR 网段。')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-secondary)', marginBottom: 12, lineHeight: 1.6 }}>{tr('公网隧道控制台访问开关已移到本页顶部「公网隧道访问」，仪表盘隧道卡片也可直接切换。')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 6 }}>{tr('当前识别到的管理端 IP（由服务端判定）：')}</div>
          <code style={{ display: 'block', padding: '10px 14px', background: 'var(--color-bg-inset)', borderRadius: 'var(--radius-sm)', fontSize: 13, fontFamily: 'var(--font-mono)', color: 'var(--color-text-secondary)', border: '1px solid var(--color-border-light)', marginBottom: 10 }}>
            {runtime.currentAdminIp || tr('未知')}
          </code>
          <textarea
            value={adminIpAllowlistText}
            disabled={isTunnelClientView}
            onChange={(e) => setAdminIpAllowlistText(e.target.value)}
            placeholder={tr('例如：\n127.0.0.1\n192.168.1.10\n192.168.1.0/24')}
            rows={4}
            style={{ ...inputStyle, fontFamily: 'var(--font-mono)', resize: 'vertical', marginBottom: 10 }}
          />
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              onClick={saveSecuritySettings}
              disabled={savingSecurity || isTunnelClientView}
              title={isTunnelClientView ? tr('公网隧道访问时不可用，请在本机/内网控制台操作') : undefined}
              className="btn btn-primary"
            >
              {savingSecurity ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存安全设置')}
            </button>
            <button
              onClick={() => {
                clearAuthSession(localStorage);
                window.location.reload();
              }}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 4,
                fontSize: 13,
                fontWeight: 500,
                padding: '6px 12px',
                borderRadius: 'var(--radius-sm)',
                border: '1px solid var(--color-danger)',
                color: 'var(--color-danger)',
                background: 'transparent',
                whiteSpace: 'nowrap',
                cursor: 'pointer',
              }}
            >{tr('退出登录')}</button>
          </div>
        </div>

        <div className="card animate-slide-up stagger-6" style={{ padding: 20, order: 5 }}>
          <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 10 }}>{tr('反探测（敏感词检测）')}</div>
          <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 12, lineHeight: 1.6 }}>{tr('用于伪装成内容审核以拦截探活请求。开启后，短文本（低于下方阈值）的非继续对话请求会被 400 拦截；多轮对话中的简短后续消息不受影响。可在每个下游 Key 上单独覆盖。')}</div>
          {isTunnelClientView && (
            <div style={{ fontSize: 12, color: 'var(--color-warning)', marginBottom: 12 }}>{tr('通过公网隧道时不允许修改安全设置。')}</div>
          )}
          <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12, flexWrap: 'wrap' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13, cursor: 'pointer' }}>
              <input
                type="checkbox"
                disabled={isTunnelClientView}
                checked={runtime.sensitiveWordDetectionEnabled}
                onChange={(e) => setRuntime((prev) => ({ ...prev, sensitiveWordDetectionEnabled: e.target.checked }))}
              />{tr('启用敏感词检测（反探活）')}</label>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, fontSize: 13 }}>{tr('短文本阈值')}<input
                type="number"
                min={1}
                max={64}
                disabled={isTunnelClientView}
                value={runtime.antiProbeMinTextLength}
                onChange={(e) => setRuntime((prev) => ({
                  ...prev,
                  antiProbeMinTextLength: Math.max(1, Math.min(64, Math.trunc(Number(e.target.value) || 1))),
                }))}
                style={{ ...inputStyle, width: 80 }}
              />
            </label>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button onClick={saveAntiProbeSettings} disabled={savingSecurity} className="btn btn-primary">
              {savingSecurity ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> {tr('保存中...')}</> : tr('保存反探测设置')}
            </button>
          </div>
        </div>

        <div style={{ gridColumn: '1 / -1', order: 5 }}>
          <RedactionSettingsCard
            settings={runtime.redaction}
            setSettings={(next) => setRuntime((prev) => ({ ...prev, redaction: next }))}
            onSave={saveRedactionSettings}
            saving={savingSecurity}
            disabled={isTunnelClientView}
          />
        </div>
      </div>
      <FactoryResetModal
        open={factoryResetOpen}
        factoryResetting={factoryResetting}
        factoryResetSecondsLeft={factoryResetSecondsLeft}
        adminToken={FACTORY_RESET_ADMIN_TOKEN}
        onClose={closeFactoryResetModal}
        onConfirm={handleFactoryReset}
      />
    </div>
  );
}
