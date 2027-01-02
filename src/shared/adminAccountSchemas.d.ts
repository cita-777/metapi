import type { z } from 'zod';
import type { CheckinDetection } from './checkinDetection.js';
import type { OAuthSessionSnapshot } from './oauthSession.js';

type Schema<T> = z.ZodType<T, T>;
type Params<T extends Record<string, z.ZodType>> = z.ZodObject<T, z.core.$strict>;
type ById = { params: Params<{ id: z.ZodInt }> };
type ByAccount = { params: Params<{ accountId: z.ZodInt }> };
type BySession = { params: Params<{ sessionId: z.ZodUUID }> };
type ReadAll<T> = { query: Params<{}>; response: Schema<T> };
type Command<Input, Output> = { body: Schema<Input>; response: Schema<Output> };
type Status = 'active' | 'disabled';
type AccountStatus = Status | 'expired';
type CredentialMode = 'session' | 'apikey' | 'auto';
type SiteBase = { id: number; name: string; url: string; platform: string; status: Status };
export declare const externalCheckinUrlSchema: Schema<string>;
type ProbeScope = 'single' | 'all';
type SiteSettings = {
  useSystemProxy: boolean; externalCheckinUrl: string | null; checkinPreset: string;
  customHeadersOverrideRequestHeaders: boolean; preserveOriginalContent: boolean;
  isPinned: boolean; sortOrder: number; globalWeight: number; maxConcurrency: number;
  postRefreshProbeEnabled: boolean; postRefreshProbeModel: string;
  postRefreshProbeScope: ProbeScope; postRefreshProbeLatencyThresholdMs: number;
};
type Endpoint = { url: string; enabled: boolean; sortOrder: number };
type SiteEdit = Partial<SiteSettings & Omit<SiteBase, 'id' | 'status'>> & {
  customHeaders?: Record<string, string> | null; proxyUrl?: string | null;
  apiEndpoints?: Array<{ url: string; enabled?: boolean; sortOrder?: number }> | null;
};
export type AdminSite = SiteBase & SiteSettings & {
  apiEndpoints: Array<Endpoint & { id: number }>;
  hasProxy: boolean; hasCustomHeaders: boolean; checkinDetection: CheckinDetection | null;
  connectionModes: Array<'apikey' | 'session' | 'password'>; oauthProvider: string | null;
  oauthAccountCount: number; accountCount: number; totalBalanceUsd: number | null;
  subscriptionSummary: {
    activeCount: number; totalUsedUsd: number; totalMonthlyLimitUsd: number | null;
    totalRemainingUsd: number | null; nextExpiresAt: string | null; planNames: string[]; updatedAt: number | null;
  } | null;
};
type SiteProbe = {
  siteScope: 'ordinary' | 'all'; accountId?: number; latencyThresholdMs?: number;
} & ({ scope: 'single'; modelName?: string } | { scope: 'all' });
type Model = {
  modelName: string; status: 'supported' | 'unsupported' | 'inconclusive' | 'skipped'; latencyMs: number | null; reason?: string;
};
type ProbeResult = { scope: ProbeScope; probed: number; unsupported: number; details: Model[] };
export type SiteProbeEvent =
  | { type: 'start'; scope: ProbeScope; modelsCount: number; modelsToProbe: string[] }
  | ({ type: 'model'; latencyExceeded?: true } & Model)
  | { type: 'action'; modelName: string; action: 'disabled' }
  | { type: 'complete'; result: ProbeResult }
  | { type: 'error'; code: string; message: string };
export declare const siteProbeEventSchema: Schema<SiteProbeEvent>;

export type AdminAccount = {
  id: number; siteId: number; identityRevision: number; status: AccountStatus; username: string | null;
  displayName: string; note: string; credentialMode: CredentialMode; isPinned: boolean; sortOrder: number;
  unitCost: number | null; oauthProvider: string | null; checkinEnabled: boolean;
  balanceUsd: number | null; balanceUsedUsd: number | null; todaySpendUsd: number | null;
  hasModelKey?: boolean; modelCount: number; lastBalanceRefresh: string | null;
  capabilities: { canCheckin: boolean; canRefreshBalance: boolean; proxyOnly: boolean };
  runtimeHealth: {
    state: 'healthy' | 'unhealthy' | 'degraded' | 'unknown' | 'disabled'; reason: string; checkedAt: string | null;
  };
  site: SiteBase; hasProxy: boolean; platformUserId: number | null;
};
type Credential = { accessToken: string; platformUserId?: number };
type Verification = Credential & { siteId: number; credentialMode: CredentialMode; proxyUrl?: string | null };
type Refresh = { refreshToken?: string; tokenExpiresAt?: number };
type Expected = { expectedIdentityRevision: number };
export type AccountInitialization =
  | { status: 'queued'; taskId: string; reused: boolean }
  | { status: 'skipped' }
  | { status: 'completed' }
  | { status: 'failed'; failedSteps: Array<'schedule' | 'tokens' | 'balance' | 'models' | 'routes' | 'quota'> };
export declare const accountInitializationSchema: Schema<AccountInitialization>;
export type SavedAccount = {
  accountId: number; identityRevision: number; status: AccountStatus; initialization: AccountInitialization;
};
type Provider = {
  provider: string; label: string; platform: string; enabled: boolean; loginType: 'oauth';
  requiresProjectId: boolean; supportsDirectAccountRouting: boolean; supportsCloudValidation: boolean; supportsNativeProxy: boolean;
};
type OAuthProxy = { proxyUrl?: string | null; useSystemProxy?: boolean };
type Started = {
  sessionId: string; provider: string; authorizationUrl: string;
  instructions: {
    redirectUri: string; callbackPort: number; callbackPath: string; manualCallbackDelayMs: number;
    sshTunnelCommand?: string; sshTunnelKeyCommand?: string;
  };
};
type QuotaWindow = {
  supported: boolean; used?: number | null; remaining?: number | null; limit?: number | null;
  resetAt?: string | null;
};
export type AdminOAuthConnection = {
  accountId: number; identityRevision: number; accountStatus: AccountStatus; siteId: number; site: SiteBase;
  provider: string; username: string | null; email?: string; accountKey?: string; planType?: string; projectId?: string;
  modelCount: number; modelsPreview: string[]; status: 'healthy' | 'abnormal'; routeChannelCount: number;
  lastModelSyncAt?: string; modelSyncFailed: boolean; hasProxy: boolean; useSystemProxy: boolean;
  routeUnit: {
    kind: 'route_unit'; id: number; name: string; strategy: 'round_robin' | 'stick_until_unavailable'; memberCount: number;
  } | null;
  quota: {
    status: 'supported' | 'unsupported' | 'error'; source: 'official' | 'reverse_engineered';
    lastSyncAt?: string;
    subscription?: { planType?: string; activeStart?: string; activeUntil?: string };
    windows: { fiveHour: QuotaWindow; sevenDay: QuotaWindow }; lastLimitResetAt?: string;
  };
};

export declare const oauthQuotaSchema: Schema<AdminOAuthConnection['quota']>;
export declare const adminAccountSchemas: {
  listSites: ReadAll<AdminSite[]>;
  getSite: ById & { response: Schema<AdminSite> };
  listCheckinPresets: ReadAll<Array<{
    id: string; label: string; platform: string; automationMode: 'automatic' | 'conditional' | 'recognize_only';
    rewardKind: 'balance' | 'points' | 'welfare' | 'expiring';
  }>>;
  detectSiteCheckin: ById & { response: Schema<CheckinDetection> };
  detectSite: Command<{ url: string }, { url: string; platform: string; initializationPresetId?: string; supportsCheckinPresets?: boolean }>;
  createSite: Command<SiteEdit & { name: string; url: string; initializationPresetId?: string },
    { id: number; initializationPresetId: string | null; checkinPreset: string }>;
  patchSite: ById & Command<
    | ({ scope: 'ordinary'; status?: Status } & SiteEdit)
    | { scope: 'oauth'; status: 'active' }
    | { scope: 'oauth'; preserveOriginalContent: boolean },
    { id: number; status: Status }
  >;
  probeSite: ById & Command<SiteProbe, ProbeResult>;
  streamSiteProbe: ById & { body: Schema<SiteProbe>; event: Schema<SiteProbeEvent> };
  listAccounts: {
    query: Params<{ includeOauth: z.ZodOptional<z.ZodBoolean>; refresh: z.ZodOptional<z.ZodBoolean> }>;
    response: Schema<{ generatedAt: string; accounts: AdminAccount[]; sites: Array<SiteBase & { oauthAccountCount: number }> }>;
  };
  verifyAccount: Command<Verification & { accountId?: number },
    | { verified: true; credentialMode: 'session' | 'apikey'; platformUserId?: number; username?: string; balanceUsd?: number | null; modelCount?: number; models?: string[] }
    | { verified: false; reason: 'needs-user-id' | 'invalid-user-id' | 'invalid-access-token' | 'shield-blocked' | 'mode-mismatch' | 'unverified' | 'rate-limited' }>;
  createAccount: Command<Verification & Refresh & {
    apiToken?: string; username?: string; displayName?: string; note?: string; status?: Status;
    checkinEnabled?: boolean; skipModelFetch?: boolean; isPinned?: boolean; sortOrder?: number;
    unitCost?: number | null; autoCreateModelKey?: boolean; creationId?: string; limitUsd?: number;
  }, SavedAccount>;
  replaceAccountSession: ById & Command<Credential & Refresh & Expected & { status: Status }, SavedAccount>;
  listOAuthProviders: ReadAll<{ defaults: { systemProxyConfigured: boolean }; providers: Provider[] }>;
  startOAuthSession: { params: Params<{ provider: z.ZodString }> } & Command<OAuthProxy & { projectId?: string; initialStatus?: Status }, Started>;
  getOAuthSession: BySession & { response: Schema<OAuthSessionSnapshot> };
  submitOAuthCallback: BySession & Command<{ callbackUrl: string }, OAuthSessionSnapshot>;
  listOAuthConnections: {
    query: Params<Record<'accountId' | 'siteId' | 'beforeId' | 'limit' | 'offset', z.ZodOptional<z.ZodInt>>>;
    response: Schema<{ items: AdminOAuthConnection[]; total: number; limit: number; offset: number }>;
  };
  startOAuthRebind: ByAccount & Command<OAuthProxy & Expected, Started>;
  deleteOAuthConnection: ByAccount & { body: Schema<Expected>; response: null };
};
