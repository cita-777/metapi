import { getSiteConnectionModes } from '../../../../shared/siteConnectionModes.js';
import type { AdminHttpOperations } from '../../../../shared/generated/adminHttp.js';
import type { ManagementAccount, ManagementSite, ManagementToken } from '../../../../shared/managementResources';
import type { ManagedRouteChannel, MarketplaceModel, OAuthConnectionInfo, OAuthConnectionsResponse, OAuthProvidersResponse } from '../../../api';
import type { DemoClock } from './clock';
import { connectionName } from './fixtures/routes';

type Profile = Pick<ManagementAccount, 'credentialMode' | 'oauthProvider'> & { platform: string };

const session = (platform: string): Profile => ({ credentialMode: 'session', oauthProvider: null, platform });
const oauth = (provider: string): Profile => ({ credentialMode: 'session', oauthProvider: provider, platform: provider });

// 每组 3 个连接里都有账号接入和订阅账号，8 号演示可以查余额的 API Key。
const PROFILES: Readonly<Record<number, Profile>> = {
  1: session('new-api'), 2: session('new-api'), 3: oauth('codex'),
  4: session('new-api'), 5: session('new-api'), 6: oauth('claude'),
  7: session('sub2api'), 8: { platform: 'openrouter', credentialMode: 'apikey', oauthProvider: null }, 9: oauth('antigravity'),
};
const API_KEY: Profile = { credentialMode: 'apikey', oauthProvider: null, platform: 'openai' };
const profileOf = (accountId: number) => PROFILES[accountId] ?? API_KEY;

/** 订阅账号按月付费，没有余额。 */
const balanceOf = (accountId: number, balance: number | null) => (profileOf(accountId).oauthProvider ? null : balance);

export const demoPlatform = (accountId: number) => profileOf(accountId).platform;
export const demoAccessType = (accountId: number) => (profileOf(accountId).oauthProvider ? 'oauth' : 'account');

export function demoSite(site: ManagementSite): ManagementSite {
  const { platform, oauthProvider } = profileOf(site.id);
  return {
    ...site, platform, oauthProvider, oauthAccountCount: oauthProvider ? 1 : 0,
    connectionModes: getSiteConnectionModes(platform, Boolean(oauthProvider)),
    totalBalanceUsd: balanceOf(site.id, site.totalBalanceUsd),
  };
}

/** 5 号正在限流，2 号变慢，和使用日志里看到的一致。 */
const TROUBLE: Readonly<Record<number, Pick<ManagementAccount['runtimeHealth'], 'state' | 'reason'>>> = {
  2: { state: 'degraded', reason: '响应变慢' },
  5: { state: 'unhealthy', reason: '模拟上游限流，请稍后再试' },
};

export function demoAccount(account: ManagementAccount, clock: DemoClock): ManagementAccount {
  const { credentialMode, oauthProvider, platform } = profileOf(account.id);
  const sessionCapable = credentialMode === 'session' && !oauthProvider;
  const canRefreshBalance = sessionCapable || platform === 'openrouter';
  const checkedAt = clock.iso(clock.now - (4 + account.id) * 60_000);
  return {
    ...account,
    credentialMode,
    oauthProvider,
    checkinEnabled: sessionCapable,
    balance: balanceOf(account.id, account.balance),
    platformUserId: sessionCapable ? 1000 + account.id : null,
    lastBalanceRefresh: canRefreshBalance ? checkedAt : null,
    ...(platform === 'openrouter' ? { balanceUsed: 8.25, hasModelKey: true } : {}),
    capabilities: { canCheckin: sessionCapable, canRefreshBalance, proxyOnly: !canRefreshBalance },
    runtimeHealth: { ...account.runtimeHealth, ...TROUBLE[account.id], checkedAt },
    site: { ...account.site, platform },
  };
}

const LONG_GROUP = '企业专线分组 Enterprise-Priority-AP-East-0123456789';
const TOKENS: readonly { accountId: number; name: string; group?: string; state?: 'disabled' | 'masked'; limited?: boolean }[] = [
  { accountId: 1, name: 'default' },
  { accountId: 1, name: '高优先级', group: 'vip' },
  { accountId: 2, name: 'default' },
  { accountId: 4, name: 'default' },
  { accountId: 4, name: '备用令牌', group: 'svip', state: 'disabled' },
  { accountId: 5, name: 'default' },
  { accountId: 5, name: '站点新建的令牌', group: 'vip', state: 'masked' },
  { accountId: 7, name: 'default', group: LONG_GROUP },
  { accountId: 7, name: '只给长名称模型使用的令牌 Long-Token-Name-0123456789-0123456789', group: LONG_GROUP, limited: true },
];

/** 一眼能看出是假的值，和真实令牌只有前缀相同。 */
export const placeholderToken = (id: number) => `sk-demo-placeholder-token-${id}`;
const maskToken = (value: string) => `sk-${value.slice(3, 6)}***${value.slice(-4)}`;

export function demoTokens(accounts: readonly ManagementAccount[], models: readonly MarketplaceModel[]): ManagementToken[] {
  return TOKENS.map(({ accountId, name, group, state, limited }, index) => {
    const id = index + 1;
    const account = accounts.find((item) => item.id === accountId)!;
    const { id: siteId, name: siteName, platform } = account.site;
    const firstModel = models.find((model) => model.accounts.some((item) => item.id === accountId));
    return {
      id, accountId, name, tokenGroup: group ?? 'default', tokenMasked: maskToken(placeholderToken(id)),
      valueStatus: state === 'masked' ? 'masked_pending' : 'ready', source: 'sync',
      enabled: state === undefined, isDefault: name === 'default', revision: 1,
      accountIdentityRevision: account.identityRevision, identityStatus: 'active',
      modelAllowlist: limited && firstModel ? [firstModel.name] : null,
      createdAt: null, updatedAt: null,
      account: { id: accountId, username: account.username, status: account.status, identityRevision: account.identityRevision },
      site: { id: siteId, name: siteName, platform },
    };
  });
}

const usable = (token: ManagementToken) => token.enabled === true && token.valueStatus === 'ready';

export function demoChannel(channel: ManagedRouteChannel, tokens: readonly ManagementToken[], lastUsedAt: string | null): ManagedRouteChannel {
  const token = tokens.find((item) => item.accountId === channel.accountId && item.isDefault);
  return {
    ...channel,
    lastUsedAt,
    lastSelectedAt: lastUsedAt,
    tokenId: token?.id ?? null,
    token: token
      ? { id: token.id, name: token.name, accountId: token.accountId, enabled: token.enabled, isDefault: token.isDefault }
      : null,
    account: {
      ...channel.account,
      balance: balanceOf(channel.accountId, channel.account.balance),
      oauthProvider: profileOf(channel.accountId).oauthProvider,
    },
    site: { ...channel.site, platform: demoPlatform(channel.site.id) },
  };
}

const tokensFor = (tokens: readonly ManagementToken[], accountId: number, model: string) =>
  tokens.filter((token) =>
    token.accountId === accountId && usable(token) && (token.modelAllowlist === null || token.modelAllowlist.includes(model)));

export function demoModel(model: MarketplaceModel, tokens: readonly ManagementToken[]): MarketplaceModel {
  const accounts = model.accounts.map((account) => {
    const { credentialMode, oauthProvider, platform } = profileOf(account.id);
    return {
      ...account, credentialMode, oauthProvider, platform, balance: balanceOf(account.id, account.balance),
      tokens: tokensFor(tokens, account.id, model.name).map(({ id, name, isDefault }) => ({ id, name, isDefault: isDefault === true })),
    };
  });
  return {
    ...model, accounts, tokenCount: accounts.reduce((sum, account) => sum + account.tokens.length, 0),
    // 每条演示路由固定有三个通道，展示已确认、待确认和不支持三种状态。
    protocolCounts: {
      chat: { supported: 2, unknown: 0, unsupported: 1 },
      messages: { supported: 1, unknown: 1, unsupported: 1 },
      responses: { supported: 1, unknown: 1, unsupported: 1 },
      gemini: { supported: 1, unknown: 0, unsupported: 2 },
    },
  };
}

/** 站点上的令牌分组。只有账号接入的连接有，其他连接返回 undefined。 */
export function tokenGroups(tokens: readonly ManagementToken[], account: ManagementAccount): string[] | undefined {
  if (!account.capabilities.canRefreshBalance || account.credentialMode === 'apikey') return undefined;
  const used = tokens.filter((token) => token.accountId === account.id).map((token) => token.tokenGroup ?? 'default');
  return [...new Set(['default', 'vip', ...used])];
}

/** 每个模型有哪些令牌可用；2 号连接的 vip 分组还没有令牌。 */
export function tokenCandidates(models: readonly MarketplaceModel[], tokens: readonly ManagementToken[]) {
  const gapAccountId = 2;
  const candidates = models.map((model) => [
    model.name,
    model.accounts.flatMap((account) => account.tokens.map((token) => ({
      accountId: account.id, tokenId: token.id, tokenName: token.name, isDefault: token.isDefault,
      username: account.username, siteId: account.siteId, siteName: account.site,
    }))),
  ] as const);
  const missing = models.flatMap((model) => {
    const account = model.accounts.find((item) => item.id === gapAccountId);
    if (!account) return [];
    const availableGroups = [...new Set(tokensFor(tokens, gapAccountId, model.name).map((token) => token.tokenGroup ?? 'default'))];
    return [[model.name, [{
      accountId: account.id, username: account.username, siteId: account.siteId, siteName: account.site,
      missingGroups: ['vip'], requiredGroups: ['default', 'vip'], availableGroups,
    }]] as const];
  });
  return {
    models: Object.fromEntries(candidates),
    modelsWithoutToken: {},
    modelsMissingTokenGroups: Object.fromEntries(missing),
    endpointTypesByModel: {},
  };
}

const provider = (id: string, label: string, requiresProjectId = false): OAuthProvidersResponse['providers'][number] => ({
  provider: id, label, platform: id, enabled: true, loginType: 'oauth', requiresProjectId,
  supportsDirectAccountRouting: true, supportsCloudValidation: true, supportsNativeProxy: true,
});

export const oauthProviders: OAuthProvidersResponse = {
  defaults: { systemProxyConfigured: false },
  providers: [
    provider('codex', 'Codex'), provider('claude', 'Claude'),
    provider('antigravity', 'Antigravity'),
  ],
};

type ManagementOAuthConnection = OAuthConnectionInfo;

function oauthQuota(providerId: string, clock: DemoClock): NonNullable<OAuthConnectionInfo['quota']> {
  const lastSyncAt = clock.iso(clock.now - 9 * 60_000);
  const none = { supported: false };
  if (providerId === 'codex') {
    return {
      status: 'supported', source: 'reverse_engineered', lastSyncAt,
      subscription: { planType: 'plus', activeStart: clock.iso(clock.now - 12 * 86_400_000), activeUntil: clock.iso(clock.now + 18 * 86_400_000) },
      windows: {
        fiveHour: { supported: true, limit: 100, used: 38, remaining: 62, resetAt: clock.iso(clock.now + 130 * 60_000) },
        sevenDay: { supported: true, limit: 100, used: 71, remaining: 29, resetAt: clock.iso(clock.now + 76 * 3_600_000) },
      },
    };
  }
  if (providerId === 'claude') {
    return { status: 'error', source: 'official', lastSyncAt, windows: { fiveHour: none, sevenDay: none } };
  }
  return { status: 'unsupported', source: 'official', windows: { fiveHour: none, sevenDay: none } };
}

export function oauthConnections(
  accounts: readonly ManagementAccount[],
  models: readonly MarketplaceModel[],
  clock: DemoClock,
): ManagementOAuthConnection[] {
  return accounts.filter((account) => account.oauthProvider).map((account): ManagementOAuthConnection => {
    const names = models.filter((model) => model.accounts.some((item) => item.id === account.id)).map((model) => model.name);
    const providerId = account.oauthProvider!;
    const { id, name, url, platform } = account.site;
    return {
      accountId: account.id, siteId: account.siteId, provider: providerId, username: connectionName(account.id),
      email: `demo-${account.id}@oauth.invalid`, accountKey: `demo-account-${account.id}`,
      planType: providerId === 'codex' ? 'plus' : undefined,
      accountStatus: account.status === 'disabled' || account.status === 'expired' ? account.status : 'active', identityRevision: account.identityRevision,
      modelCount: names.length, modelsPreview: names.slice(0, 10), status: 'healthy', quota: oauthQuota(providerId, clock),
      // 每条路由给它的每个连接各一条通道。
      routeChannelCount: names.length, lastModelSyncAt: clock.iso(clock.now - 2 * 3_600_000), modelSyncFailed: false,
      useSystemProxy: false, hasProxy: false, routeUnit: null, site: { id, name, url, platform, status: account.site.status === 'disabled' ? 'disabled' : 'active' },
    };
  }).sort((left, right) => right.accountId - left.accountId);
}

export function listOauthConnections(
  connections: readonly ManagementOAuthConnection[],
  { limit = 50, offset = 0, beforeId, accountId, siteId }: AdminHttpOperations['listOAuthConnections']['input']['query'],
): OAuthConnectionsResponse {
  const matched = connections.filter(item => (!siteId || item.siteId === siteId) && (!accountId || item.accountId === accountId));
  if (beforeId) offset = 0;
  const page = beforeId ? matched.filter(item => item.accountId < beforeId) : matched;
  return { items: page.slice(offset, offset + limit), total: matched.length, limit, offset };
}
