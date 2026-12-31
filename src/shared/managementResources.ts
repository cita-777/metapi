import type { BalanceConversion } from './officialBalance.js';
import type { AdminSite } from './adminAccountSchemas.js';

export type ManagementSite = AdminSite;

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
  site: Pick<ManagementSite, 'id' | 'name' | 'url' | 'platform'> & { status: string };
  hasProxy: boolean;
  platformUserId: number | null;
};

export type ManagementAccountsResponse = {
  generatedAt: string;
  accounts: ManagementAccount[];
};

export type { ManagementToken, ManagementDownstreamKey } from './keyAdminContracts.js';
export type { OpenRouterKey, OpenRouterKeyAction, OpenRouterKeyScope, OpenRouterKeyResult } from './keyAdminContracts.js';
