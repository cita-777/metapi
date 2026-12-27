import type { BalanceConversion } from '../../shared/officialBalance.js';
import type { CheckinDetection } from '../../shared/checkinDetection.js';

export type ManagementSite = {
  id: number;
  name: string;
  url: string;
  platform: string;
  status: string;
  isPinned: boolean;
  sortOrder: number;
  globalWeight: number;
  maxConcurrency: number;
  useSystemProxy: boolean;
  externalCheckinUrl: string | null;
  checkinPreset: string;
  checkinDetection: CheckinDetection | null;
  customHeadersOverrideRequestHeaders: boolean;
  preserveOriginalContent: boolean;
  postRefreshProbeEnabled: boolean;
  postRefreshProbeModel: string;
  postRefreshProbeScope: 'single' | 'all';
  postRefreshProbeLatencyThresholdMs: number;
  apiEndpoints: Array<{ id: number; url: string; enabled: boolean; sortOrder: number }>;
  accountCount: number;
  /** 站点表单可用的普通凭据。授权提供方另行管理。 */
  connectionModes?: Array<'apikey' | 'session' | 'password'>;
  oauthProvider?: string | null;
  oauthAccountCount?: number;
  totalBalance: number;
  hasProxy: boolean;
  hasCustomHeaders: boolean;
};

export type ManagementAccount = {
  id: number;
  identityRevision: number;
  siteId: number;
  username: string | null;
  displayName: string;
  note: string;
  status: string;
  credentialMode: 'auto' | 'session' | 'apikey';
  isPinned: boolean;
  sortOrder: number;
  unitCost: number | null;
  oauthProvider: string | null;
  checkinEnabled: boolean;
  balance: number | null;
  balanceUsed?: number | null;
  balanceConversion?: BalanceConversion;
  hasModelKey?: boolean;
  modelCount: number;
  lastBalanceRefresh: string | null;
  capabilities: { canCheckin: boolean; canRefreshBalance: boolean; proxyOnly: boolean };
  runtimeHealth: { state: string; reason: string; checkedAt: string | null };
  site: Pick<ManagementSite, 'id' | 'name' | 'url' | 'platform' | 'status'>;
  hasProxy: boolean;
  platformUserId: number | null;
};

export type ManagementAccountsResponse = {
  generatedAt: string;
  accounts: ManagementAccount[];
};

export type ManagementToken = {
  id: number;
  accountId: number;
  name: string;
  tokenGroup: string | null;
  tokenMasked: string;
  valueStatus: string;
  source: string | null;
  enabled: boolean | null;
  isDefault: boolean | null;
  revision: number;
  accountIdentityRevision: number;
  identityStatus: string;
  modelAllowlist: string[] | null;
  account: { id: number; username: string | null; status: string | null };
  site: { id: number; name: string; url: string; platform: string };
};

export type ManagementDownstreamKey = {
  id: number;
  name: string;
  keyMasked: string;
  description: string | null;
  groupName: string | null;
  tags: string[];
  enabled: boolean;
  expiresAt: string | null;
  maxCost: number | null;
  usedCost: number;
  maxRequests: number | null;
  usedRequests: number;
  supportedModels: string[];
  allowedRouteIds: number[];
  siteWeightMultipliers: Record<number, number>;
  excludedSiteIds: number[];
  excludedCredentialRefs: Array<{ kind: 'account_token' | 'default_api_key'; siteId: number; accountId: number; tokenId?: number }>;
  lastUsedAt: string | null;
  createdAt: string | null;
  updatedAt: string | null;
};

export type OpenRouterKey = {
  ref: string;
  name: string;
  label: string;
  disabled: boolean;
  expired: boolean;
  expiresAt: string | null;
  limit: number | null;
  reset: string | null;
  usage: number;
  remaining: number | null;
  currentManagement: boolean;
  local: 'enabled' | 'disabled' | null;
};

export type OpenRouterKeyScope = { siteId: number; accountId: number; expectedIdentityRevision: number };
export type OpenRouterKeyAction =
  | { action: 'list' }
  | { action: 'update'; ref: string; changes: { disabled: boolean } | { limit: number | null } }
  | { action: 'delete'; ref: string; confirm: true }
  | { action: 'use'; ref: string; token: string };

export type OpenRouterKeyResult =
  | { items: OpenRouterKey[]; localChanged: boolean }
  | { item: OpenRouterKey | null; missing?: boolean; localChanged: boolean; warning?: string };
