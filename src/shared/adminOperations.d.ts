export const emptyCommandSchema: z.ZodObject<{}, z.core.$strict>;
export const adminRotationSchema: z.ZodObject<{
    oldToken: z.ZodString;
    newToken: z.ZodString;
}, z.core.$strict>;
export const monitorSettingsSchema: z.ZodObject<{
    ldohCookie: z.ZodNullable<z.ZodString>;
}, z.core.$strict>;
export const notificationTestSchema: z.ZodObject<{
    channel: z.ZodOptional<z.ZodEnum<{
        webhook: "webhook";
        bark: "bark";
        serverchan: "serverchan";
        telegram: "telegram";
        smtp: "smtp";
    }>>;
}, z.core.$strict>;
export const proxyTestSettingsSchema: z.ZodObject<{
    proxyUrl: z.ZodOptional<z.ZodString>;
}, z.core.$strict>;
export const runtimeSettingsPatchSchema: z.ZodObject<{
    workspaceName: z.ZodOptional<z.ZodString>;
    checkinEnabled: z.ZodOptional<z.ZodBoolean>;
    checkinScheduleMode: z.ZodOptional<z.ZodEnum<{
        cron: "cron";
        interval: "interval";
    }>>;
    checkinCron: z.ZodOptional<z.ZodString>;
    checkinIntervalHours: z.ZodOptional<z.ZodNumber>;
    balanceRefreshCron: z.ZodOptional<z.ZodString>;
    balanceCnyPerUsd: z.ZodOptional<z.ZodNumber>;
    defaultRoutePreset: z.ZodOptional<z.ZodEnum<{
        balanced: "balanced";
        stable: "stable";
        cost: "cost";
    }>>;
    systemProxyUrl: z.ZodOptional<z.ZodString>;
    proxyToken: z.ZodOptional<z.ZodUnion<readonly [z.ZodLiteral<"">, z.ZodString]>>;
    adminIpAllowlist: z.ZodOptional<z.ZodUnion<readonly [z.ZodArray<z.ZodString>, z.ZodString]>>;
    clearSecrets: z.ZodOptional<z.ZodArray<z.ZodEnum<{
        serverChanKey: "serverChanKey";
        telegramBotToken: "telegramBotToken";
        smtpPass: "smtpPass";
    }>>>;
    payloadRules: z.ZodOptional<z.ZodNullable<z.ZodRecord<z.ZodString, z.ZodUnknown>>>;
    modelAvailabilityProbeEnabled: z.ZodOptional<z.ZodBoolean>;
    codexUpstreamWebsocketEnabled: z.ZodOptional<z.ZodBoolean>;
    responsesCompactFallbackToResponsesEnabled: z.ZodOptional<z.ZodBoolean>;
    protocolRoutingMode: z.ZodOptional<z.ZodEnum<{
        default: "default";
        prefer: "prefer";
        strict: "strict";
    }>>;
    disableCrossProtocolFallback: z.ZodOptional<z.ZodBoolean>;
    proxyEmptyContentFailEnabled: z.ZodOptional<z.ZodBoolean>;
    proxyRequestTimeoutSec: z.ZodOptional<z.ZodUnion<readonly [z.ZodLiteral<0>, z.ZodInt]>>;
    proxyMaxChannelAttempts: z.ZodOptional<z.ZodInt>;
    proxyGlobalConcurrencyLimit: z.ZodOptional<z.ZodInt>;
    proxyFirstByteTimeoutSec: z.ZodOptional<z.ZodNumber>;
    proxySessionChannelConcurrencyLimit: z.ZodOptional<z.ZodNumber>;
    proxySessionChannelQueueWaitMs: z.ZodOptional<z.ZodNumber>;
    proxyDebugTraceEnabled: z.ZodOptional<z.ZodBoolean>;
    proxyDebugCaptureHeaders: z.ZodOptional<z.ZodBoolean>;
    proxyDebugCaptureBodies: z.ZodOptional<z.ZodBoolean>;
    proxyDebugCaptureStreamChunks: z.ZodOptional<z.ZodBoolean>;
    proxyDebugTargetSessionId: z.ZodOptional<z.ZodString>;
    proxyDebugTargetClientKind: z.ZodOptional<z.ZodString>;
    proxyDebugTargetModel: z.ZodOptional<z.ZodString>;
    proxyDebugRetentionHours: z.ZodOptional<z.ZodNumber>;
    proxyDebugMaxBodyBytes: z.ZodOptional<z.ZodNumber>;
    logCleanupCron: z.ZodOptional<z.ZodString>;
    logCleanupUsageLogsEnabled: z.ZodOptional<z.ZodBoolean>;
    logCleanupProgramLogsEnabled: z.ZodOptional<z.ZodBoolean>;
    logCleanupRetentionDays: z.ZodOptional<z.ZodNumber>;
    notifyEnabled: z.ZodOptional<z.ZodBoolean>;
    notifyBalance: z.ZodOptional<z.ZodBoolean>;
    notifyErrors: z.ZodOptional<z.ZodBoolean>;
    notifyBalanceThresholdUsd: z.ZodOptional<z.ZodNumber>;
    notifyCooldownSec: z.ZodOptional<z.ZodNumber>;
    webhookUrl: z.ZodOptional<z.ZodString>;
    webhookEnabled: z.ZodOptional<z.ZodBoolean>;
    barkUrl: z.ZodOptional<z.ZodString>;
    barkEnabled: z.ZodOptional<z.ZodBoolean>;
    serverChanEnabled: z.ZodOptional<z.ZodBoolean>;
    serverChanKey: z.ZodOptional<z.ZodString>;
    telegramEnabled: z.ZodOptional<z.ZodBoolean>;
    telegramApiBaseUrl: z.ZodOptional<z.ZodString>;
    telegramBotToken: z.ZodOptional<z.ZodString>;
    telegramChatId: z.ZodOptional<z.ZodString>;
    telegramUseSystemProxy: z.ZodOptional<z.ZodBoolean>;
    telegramMessageThreadId: z.ZodOptional<z.ZodString>;
    smtpEnabled: z.ZodOptional<z.ZodBoolean>;
    smtpHost: z.ZodOptional<z.ZodString>;
    smtpPort: z.ZodOptional<z.ZodNumber>;
    smtpSecure: z.ZodOptional<z.ZodBoolean>;
    smtpUser: z.ZodOptional<z.ZodString>;
    smtpPass: z.ZodOptional<z.ZodString>;
    smtpFrom: z.ZodOptional<z.ZodString>;
    smtpTo: z.ZodOptional<z.ZodString>;
    routingFallbackUnitCost: z.ZodOptional<z.ZodNumber>;
    tokenRouterFailureCooldownMaxSec: z.ZodOptional<z.ZodNumber>;
    routingWeights: z.ZodOptional<z.ZodObject<{
        baseWeightFactor: z.ZodOptional<z.ZodNumber>;
        valueScoreFactor: z.ZodOptional<z.ZodNumber>;
        costWeight: z.ZodOptional<z.ZodNumber>;
        balanceWeight: z.ZodOptional<z.ZodNumber>;
        usageWeight: z.ZodOptional<z.ZodNumber>;
    }, z.core.$strict>>;
    proxyErrorKeywords: z.ZodOptional<z.ZodUnion<readonly [z.ZodArray<z.ZodString>, z.ZodString]>>;
    globalBlockedBrands: z.ZodOptional<z.ZodUnion<readonly [z.ZodArray<z.ZodString>, z.ZodString]>>;
    globalAllowedModels: z.ZodOptional<z.ZodUnion<readonly [z.ZodArray<z.ZodString>, z.ZodString]>>;
}, z.core.$strict>;
export const databaseTargetSchema: z.ZodObject<{
    dialect: z.ZodEnum<{
        sqlite: "sqlite";
        mysql: "mysql";
        postgres: "postgres";
    }>;
    connectionString: z.ZodString;
    ssl: z.ZodOptional<z.ZodBoolean>;
}, z.core.$strict>;
export const databaseMigrationSchema: z.ZodObject<{
    dialect: z.ZodEnum<{
        sqlite: "sqlite";
        mysql: "mysql";
        postgres: "postgres";
    }>;
    connectionString: z.ZodString;
    ssl: z.ZodOptional<z.ZodBoolean>;
    overwrite: z.ZodDefault<z.ZodBoolean>;
}, z.core.$strict>;
export const maintenanceCommandSchema: z.ZodObject<{
    action: z.ZodEnum<{
        "clear-cache": "clear-cache";
        "clear-usage": "clear-usage";
        "factory-reset": "factory-reset";
    }>;
    confirmed: z.ZodLiteral<true>;
}, z.core.$strict>;
export const backupExportSchema: z.ZodObject<{
    type: z.ZodOptional<z.ZodEnum<{
        all: "all";
        accounts: "accounts";
        preferences: "preferences";
    }>>;
}, z.core.$strict>;
export const backupImportSchema: z.ZodObject<{
    data: z.ZodRecord<z.ZodString, z.ZodUnknown>;
}, z.core.$strict>;
export const webdavTransferSchema: z.ZodObject<{
    fileUrl: z.ZodString;
    username: z.ZodString;
    exportType: z.ZodEnum<{
        all: "all";
        accounts: "accounts";
        preferences: "preferences";
    }>;
}, z.core.$strict>;
export const backupWebdavSchema: z.ZodObject<{
    enabled: z.ZodOptional<z.ZodBoolean>;
    fileUrl: z.ZodOptional<z.ZodString>;
    username: z.ZodOptional<z.ZodString>;
    password: z.ZodOptional<z.ZodString>;
    clearPassword: z.ZodOptional<z.ZodBoolean>;
    exportType: z.ZodOptional<z.ZodEnum<{
        all: "all";
        accounts: "accounts";
        preferences: "preferences";
    }>>;
    autoSyncEnabled: z.ZodOptional<z.ZodBoolean>;
    autoSyncCron: z.ZodOptional<z.ZodString>;
}, z.core.$strict>;
export const updateConfigSchema: z.ZodObject<{
    enabled: z.ZodOptional<z.ZodBoolean>;
    autoCheck: z.ZodOptional<z.ZodBoolean>;
    channel: z.ZodOptional<z.ZodEnum<{
        stable: "stable";
        development: "development";
    }>>;
}, z.core.$strict>;
export const updateCommandSchema: z.ZodObject<{
    action: z.ZodEnum<{
        deploy: "deploy";
        rollback: "rollback";
    }>;
    targetVersion: z.ZodOptional<z.ZodString>;
}, z.core.$strict>;
import { z } from 'zod';
