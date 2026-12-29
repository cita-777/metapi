import { ApiTokenCreationError } from './platforms/base.js';
import { isTokenExpiredError } from './alertRules.js';
import { AccountUpdateConflictError } from './accountIdentityTransaction.js';
import { API_KEY_REJECTED_MESSAGE } from './apiKeyRejection.js';
import { and, eq } from 'drizzle-orm';
import type { z } from 'zod';
import { adminAccountSchemas, type SavedAccount } from '../../shared/adminAccountSchemas.js';
import { usesManagementKey } from '../../shared/siteConnectionModes.js';
import { db, schema } from '../db/index.js';
import { updateAccountSessionCredentials } from './accountCredentialUpdateService.js';
import { ResourceIdentityError } from './accountIdentityService.js';
import { accountInitializationResult } from './accountInitializationService.js';
import { AccountVerificationError, isVerificationTimeoutError } from './accountVerificationDiagnostics.js';
import { hasOauthProvider, readBoundPlatformUserId, resolveProxyUrlFromExtraConfig } from './accountExtraConfig.js';
import { prepareAccountTokenVerification } from './accountTokenVerification.js';
import { getAccountsSnapshot } from './accountsOverviewService.js';
import { projectManagementAccount, publicSiteUrl } from './managementResourceProjection.js';
import { isApiKeyRejected } from './apiKeyRejection.js';
import { requireSiteApiBaseUrl } from './siteApiEndpointService.js';
import { parseSiteProxyUrlInput, withAccountProxyOverride } from './siteProxy.js';
import { createManualAccount, getModelsWithSiteApiEndpointPool } from './manualAccountCreationService.js';
import { getAdapter } from './platforms/index.js';

type VerifyInput = z.infer<typeof adminAccountSchemas.verifyAccount.body>;
type Verification = z.infer<typeof adminAccountSchemas.verifyAccount.response>;
type CreateAccount = z.infer<typeof adminAccountSchemas.createAccount.body>;
type ReplaceSession = z.infer<typeof adminAccountSchemas.replaceAccountSession.body>;

export async function listAccounts(query: z.infer<typeof adminAccountSchemas.listAccounts.query> = {}) {
  const { includeOauth, refresh } = adminAccountSchemas.listAccounts.query.parse(query);
  const { generatedAt, payload } = await getAccountsSnapshot({ forceRefresh: refresh });
  const accounts = payload.accounts.filter((row) => includeOauth !== false || !hasOauthProvider(row)).map((row) => {
    // 官方余额适配器已经按观察时的汇率换算。原币信息只供页面解释换算依据。
    const { balance, balanceUsed, ...account } = projectManagementAccount(row);
    return { ...account, balanceUsd: balance, balanceUsedUsd: balanceUsed ?? null, todaySpendUsd: row.todaySpend };
  });
  const sites = payload.sites.map(({ id, name, url, platform, status, oauthAccountCount }) => ({
    id, name, url: publicSiteUrl(url), platform, status, oauthAccountCount: oauthAccountCount ?? 0,
  }));
  return adminAccountSchemas.listAccounts.response.parse({ generatedAt, accounts, sites });
}

// 页面上的折算依据必须与已展示的余额来自同一份快照。脚本始终只读取美元值。
export async function listBalanceConversions({ generatedAt }: { generatedAt: string }) {
  const snapshot = await getAccountsSnapshot();
  if (snapshot.generatedAt !== generatedAt) return [];
  return snapshot.payload.accounts.flatMap(({ id, identityRevision, balanceConversion }) =>
    balanceConversion ? [{ id, identityRevision, conversion: balanceConversion }] : []);
}

export async function verifyAccount(input: VerifyInput): Promise<Verification> {
  const body = adminAccountSchemas.verifyAccount.body.parse(input);
  const { siteId, accessToken, credentialMode, accountId } = body;
  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, siteId)).get();
  if (!site) throw new ResourceIdentityError(404, '没有找到这个站点，请刷新页面');
  const adapter = getAdapter(site.platform);
  if (!adapter) throw new ResourceIdentityError(422, '目标平台不支持此连接方式');
  const proxy = parseSiteProxyUrlInput(body.proxyUrl);
  if (!proxy.valid) throw new ResourceIdentityError(400, '代理地址无效');
  let proxyUrl = proxy.proxyUrl;
  let platformUserId = body.platformUserId;
  if (accountId !== undefined) {
    const account = await db.select({ extraConfig: schema.accounts.extraConfig }).from(schema.accounts)
      .where(and(eq(schema.accounts.id, accountId), eq(schema.accounts.siteId, siteId))).get();
    if (!account) throw new ResourceIdentityError(404, '账号不存在');
    const bound = readBoundPlatformUserId(account.extraConfig);
    if (bound === null || (bound !== undefined && platformUserId !== undefined && bound !== platformUserId)) {
      return { verified: false, reason: 'invalid-user-id' };
    }
    platformUserId ??= bound;
    if (!proxy.present) proxyUrl = resolveProxyUrlFromExtraConfig(account.extraConfig);
  }
  const verification = prepareAccountTokenVerification(site, adapter, accessToken, platformUserId, platformUserId);
  try {
    return await withAccountProxyOverride(proxyUrl, async (): Promise<Verification> => {
      if (credentialMode === 'apikey' && !usesManagementKey(site.platform)) {
        if (adapter.describeApiKeyMisuse?.(accessToken)) return { verified: false, reason: 'mode-mismatch' };
        const checkUser = adapter.platformName === 'new-api' && platformUserId === undefined;
        let endpoint: string | undefined;
        let readError: unknown;
        const models = await getModelsWithSiteApiEndpointPool(site, adapter, accessToken, platformUserId, (base) => {
          endpoint = base;
        }).catch((error: unknown) => { readError = error; return []; });
        const available = models.filter((model) => typeof model === 'string' && model.trim());
        if (available.length) {
          return { verified: true, credentialMode, modelCount: available.length, models: available.slice(0, 10) };
        }
        if ((!readError || checkUser) && await isApiKeyRejected(site, accessToken, endpoint)) {
          return { verified: false, reason: 'invalid-access-token' };
        }
        if (checkUser || isVerificationTimeoutError(readError)) {
          const base = endpoint ?? await requireSiteApiBaseUrl(site).catch(() => null);
          const failure = base && await verification.diagnose(base);
          if (failure) return { verified: false, reason: failure.reason };
        }
        return { verified: false, reason: 'unverified' };
      }

      const result = await (usesManagementKey(site.platform) ? verification.verify() : verification.verifyPreview());
      if (result.tokenType === 'unknown') return { verified: false, reason: 'unverified' };
      if (credentialMode !== 'auto' && result.tokenType !== credentialMode) return { verified: false, reason: 'mode-mismatch' };
      if (result.tokenType === 'apikey') {
        return { verified: true, credentialMode: 'apikey', modelCount: result.models?.length, models: result.models?.slice(0, 10) };
      }
      return {
        verified: true, credentialMode: 'session', platformUserId: result.platformUserId,
        username: result.userInfo?.username || undefined, balanceUsd: result.balance?.balance ?? null,
      };
    });
  } catch (error) {
    if (error instanceof Error && isTokenExpiredError({ message: error.message })) return { verified: false, reason: 'invalid-access-token' };
    return { verified: false, reason: error instanceof AccountVerificationError ? error.reason : 'unverified' };
  }
}

export async function createAccount(input: CreateAccount): Promise<SavedAccount> {
  const body = adminAccountSchemas.createAccount.body.parse(input);
  const site = await db.select().from(schema.sites).where(eq(schema.sites.id, body.siteId)).get();
  if (!site) throw new ResourceIdentityError(404, '没有找到这个站点，请刷新页面');
  const adapter = getAdapter(site.platform);
  if (!adapter) throw new ResourceIdentityError(422, '目标平台不支持此连接方式');
  if (body.autoCreateModelKey && (!body.creationId || !usesManagementKey(site.platform) || body.credentialMode === 'apikey' || body.apiToken)) {
    throw new ResourceIdentityError(400, '模型 Key 创建参数无效');
  }
  const { account, initialization } = await createManualAccount({
    body, site, adapter, credentialMode: body.credentialMode, rawAccessToken: body.accessToken, expectedPlatformUserId: body.platformUserId,
  });
  return adminAccountSchemas.createAccount.response.parse({
    accountId: account.id, identityRevision: account.identityRevision, status: account.status, initialization,
  });
}

export async function replaceAccountSession(accountId: number, input: ReplaceSession): Promise<SavedAccount> {
  const { status, ...credentials } = adminAccountSchemas.replaceAccountSession.body.parse(input);
  const row = await db.select().from(schema.accounts)
    .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
    .where(eq(schema.accounts.id, accountId)).get();
  if (!row) throw new ResourceIdentityError(404, '账号不存在');
  const { account, convergence } = await updateAccountSessionCredentials(row.accounts, row.sites, {
    ...credentials, updates: { status },
  });
  const refresh = status === 'active';
  return adminAccountSchemas.replaceAccountSession.response.parse({
    accountId, identityRevision: account.identityRevision, status: account.status,
    initialization: accountInitializationResult(convergence, {
      balance: refresh, models: refresh, tokenSyncFailed: convergence.defaultTokenSaveFailed,
    }),
  });
}

export function accountFailure(error: unknown) {
  function reject<const S extends 400 | 404 | 409 | 422>(status: S, code: string, message: string) {
    return { status, body: { code, message } };
  }
  if (error instanceof ApiTokenCreationError && error.outcome === 'not_created') {
    return reject(400, 'CREATION_REJECTED', error.message);
  }
  if (error instanceof Error && error.message === '可能已创建，请先到 OpenRouter 核对，勿重复提交') {
    return reject(409, 'CREATION_UNCONFIRMED', error.message);
  }
  if (error instanceof Error && (error.message === 'OpenRouter 已创建模型 Key「metapi」，本地保存失败或连接身份已变化，请到 OpenRouter 核对并移除该 Key'
    || error.message === 'OpenRouter 已创建模型 Key「metapi」，连接身份随后已变化，请先核对')) {
    return reject(409, 'MODEL_KEY_CREATED', error.message);
  }
  if (error instanceof AccountUpdateConflictError && error.message === '验证期间站点已变更，请重新打开表单') {
    return reject(409, 'SITE_CHANGED', error.message);
  }
  if (error instanceof AccountVerificationError) return reject(422, error.reason, error.message);
  if (error instanceof AccountUpdateConflictError || (error instanceof ResourceIdentityError && error.statusCode === 409)) {
    return reject(409, 'ACCOUNT_CONFLICT', '连接身份、凭据或站点已变更，请重新读取并验证');
  }
  if (error instanceof ResourceIdentityError) {
    if (error.statusCode === 404) return reject(404, 'ACCOUNT_NOT_FOUND', '没有找到这个站点或连接，请刷新页面');
    if (error.statusCode === 400) return reject(400, 'INVALID_ACCOUNT', '连接参数无效，请核对设置和凭据');
    return reject(422, 'ACCOUNT_UNAVAILABLE', '目标平台不支持此连接方式');
  }
  if (error instanceof Error) {
    if (error.message === API_KEY_REJECTED_MESSAGE) return reject(422, 'invalid-access-token', API_KEY_REJECTED_MESSAGE);
    if (error.message === '正在创建或已提交过本次操作，请先到 OpenRouter 核对，勿重复提交') {
      return reject(409, 'CREATION_CONFLICT', error.message);
    }
    if (['这是站点级访问令牌，不是 API Key', '这是管理 Key，请切换到管理 Key 模式', '这是普通 API Key，请切换到 API Key 模式',
      '当前凭证是 API Key，请切换到 API Key 模式，或改用 Session Token'].includes(error.message)) {
      return reject(422, 'mode-mismatch', error.message);
    }
    if (error.message === 'OpenRouter Key 无效或已过期') return reject(422, 'invalid-access-token', error.message);
    if (error.message === '站点已禁用，无法创建令牌') return reject(409, 'SITE_DISABLED', error.message);
    if ('requiresVerification' in error && error.requiresVerification) {
      return reject(422, 'VERIFICATION_REQUIRED', '凭据没有通过验证，请核对后重试');
    }
  }
  throw error;
}
