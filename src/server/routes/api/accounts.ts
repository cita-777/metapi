import { FastifyInstance } from 'fastify';
import { db, schema } from '../../db/index.js';
import { parsePositiveIntParam } from '../../shared/routeParams.js';
import { insertAndGetById } from '../../db/insertHelpers.js';
import { and, eq, inArray, sql } from 'drizzle-orm';
import { refreshBalance } from '../../services/balanceService.js';
import { appendSessionTokenRebindHint } from '../../services/alertRules.js';
import { getAdapter } from '../../services/platforms/index.js';
import {
  convergeAccountMutation,
  rebuildRoutesBestEffort,
} from '../../services/accountMutationWorkflow.js';
import {
  getCredentialModeFromExtraConfig,
  getProxyUrlFromExtraConfig,
  guessPlatformUserIdFromUsername,
  getSub2ApiAuthFromExtraConfig,
  mergeAccountExtraConfig,
  resolvePlatformUserId,
} from '../../services/accountExtraConfig.js';
import { encryptAccountPassword } from '../../services/accountCredentialService.js';
import { applyAccountUpdateWorkflow } from '../../services/accountUpdateWorkflow.js';
import {
  withAccountProxyOverride,
  withSiteRecordProxyRequestInit,
} from '../../services/siteProxy.js';
import { createRateLimitGuard } from '../../middleware/requestRateLimit.js';
import { getAccountsSnapshot } from '../../services/accountsOverviewService.js';
import {
  normalizeExtraConfigInput,
  parseAccountBatchPayload,
  parseAccountCreatePayload,
  parseAccountLoginPayload,
  parseAccountRebindSessionPayload,
  parseAccountUpdatePayload,
  parseAccountVerifyTokenPayload,
} from '../../contracts/accountsRoutePayloads.js';
import {
  requireSiteApiBaseUrl,
  runWithSiteApiEndpointPool,
} from '../../services/siteApiEndpointService.js';
import {
  buildBatchApiKeyConnectionName,
  parseBatchApiKeys,
} from '../../services/apiKeyBatch.js';
import { createManualAccount } from '../../services/manualAccountCreationService.js';
import {
  ACCOUNT_VERIFY_TIMEOUT_MS,
  buildAccountVerifyTimeoutMessage,
  buildCapabilitiesForAccount,
  hasSessionTokenValue,
  isVerificationTimeoutError,
  normalizeBatchIds,
  normalizeLoginFailure,
  normalizeManagedRefreshToken,
  normalizeManagedTokenExpiresAt,
  normalizePinnedFlag,
  normalizeSortOrder,
  parseBooleanFlag,
  resolveRequestedCreateTokens,
  resolveRequestedCredentialMode,
  resolveStoredCredentialMode,
  resolveUserIdFailureReason,
  withTimeout,
  buildCapabilitiesFromCredentialMode,
  type VerifyFailureReason,
} from './accountsPure.js';
import { registerAccountModelRoutes } from './accountsModelsRoutes.js';
import { registerAccountHealthRoutes } from './accountsHealthRoutes.js';

const limitAccountLogin = createRateLimitGuard({
  bucket: 'accounts-login',
  max: 5,
  windowMs: 60_000,
});

const limitAccountVerifyToken = createRateLimitGuard({
  bucket: 'accounts-verify-token',
  max: 30,
  windowMs: 60_000,
});

async function getNextAccountSortOrder(): Promise<number> {
  const row = await db
    .select({ maxSortOrder: sql<number>`max(${schema.accounts.sortOrder})` })
    .from(schema.accounts)
    .get();
  const currentMax = Number(row?.maxSortOrder ?? -1);
  return Number.isFinite(currentMax) ? Math.max(0, currentMax + 1) : 0;
}

const ACCOUNT_VERIFY_DIAG_TIMEOUT_MS = 2_500;

async function getModelsWithSiteApiEndpointPool(
  site: typeof schema.sites.$inferSelect,
  adapter: NonNullable<ReturnType<typeof getAdapter>>,
  accessToken: string,
  platformUserId?: number,
): Promise<string[]> {
  const timeoutMessage = buildAccountVerifyTimeoutMessage();
  const deadline = Date.now() + ACCOUNT_VERIFY_TIMEOUT_MS;
  return runWithSiteApiEndpointPool(site, (target) => {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      throw new Error(timeoutMessage);
    }
    return withTimeout(
      () => adapter.getModels(target.baseUrl, accessToken, platformUserId),
      remainingMs,
      timeoutMessage,
    );
  });
}

export async function accountsRoutes(app: FastifyInstance) {
  // List all accounts (with site info)
  app.get<{ Querystring: { refresh?: string } }>(
    '/api/accounts',
    async (request, reply) => {
      const snapshot = await getAccountsSnapshot({
        forceRefresh: parseBooleanFlag(request.query.refresh),
      });
      reply.header('x-accounts-snapshot-cache', snapshot.cacheStatus);
      return {
        generatedAt: snapshot.generatedAt,
        accounts: snapshot.payload.accounts,
        sites: snapshot.payload.sites,
      };
    },
  );

  // Login to a site and auto-create account
  app.post<{ Body: unknown }>(
    '/api/accounts/login',
    { preHandler: [limitAccountLogin] },
    async (request, reply) => {
      const parsedBody = parseAccountLoginPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      const { siteId, username, password } = parsedBody.data;

      // Get site info
      const site = await db
        .select()
        .from(schema.sites)
        .where(eq(schema.sites.id, siteId))
        .get();
      if (!site) return { success: false, message: 'site not found' };

      // Get platform adapter
      const adapter = getAdapter(site.platform);
      if (!adapter)
        return { success: false, message: `不支持的平台: ${site.platform}` };

      // Login to the target site
      const loginResult = await adapter.login(site.url, username, password);
      if (!loginResult.success || !loginResult.accessToken) {
        const normalizedFailure = normalizeLoginFailure(loginResult.message);
        return {
          success: false,
          shieldBlocked: normalizedFailure.shieldBlocked,
          message: normalizedFailure.message,
        };
      }

      const guessedPlatformUserId = guessPlatformUserIdFromUsername(username);

      // Auto-fetch API token(s)
      let apiToken: string | null = null;
      let apiTokens: Array<{
        name?: string | null;
        key?: string | null;
        enabled?: boolean | null;
      }> = [];
      try {
        apiToken = await adapter.getApiToken(
          site.url,
          loginResult.accessToken,
          guessedPlatformUserId,
        );
      } catch {}
      try {
        apiTokens = await adapter.getApiTokens(
          site.url,
          loginResult.accessToken,
          guessedPlatformUserId,
        );
      } catch {}

      const preferredApiToken =
        apiTokens.find((token) => token.enabled !== false && token.key)?.key ||
        apiToken ||
        null;
      const existing = await db
        .select()
        .from(schema.accounts)
        .where(
          and(
            eq(schema.accounts.siteId, siteId),
            eq(schema.accounts.username, username),
          ),
        )
        .get();

      const extraConfigPatch: Record<string, unknown> = {
        credentialMode: 'session',
        autoRelogin: {
          username,
          passwordCipher: encryptAccountPassword(password),
          updatedAt: new Date().toISOString(),
        },
      };
      if (guessedPlatformUserId) {
        extraConfigPatch.platformUserId = guessedPlatformUserId;
      }
      const extraConfig = mergeAccountExtraConfig(
        existing?.extraConfig,
        extraConfigPatch,
      );

      // Create or update account
      let accountId = existing?.id;
      if (existing) {
        await db
          .update(schema.accounts)
          .set({
            accessToken: loginResult.accessToken,
            apiToken: preferredApiToken || undefined,
            checkinEnabled: true,
            status: 'active',
            extraConfig,
            updatedAt: new Date().toISOString(),
          })
          .where(eq(schema.accounts.id, existing.id))
          .run();
      } else {
        const created = await insertAndGetById<
          typeof schema.accounts.$inferSelect
        >({
          table: schema.accounts,
          idColumn: schema.accounts.id,
          values: {
            siteId,
            username,
            accessToken: loginResult.accessToken,
            apiToken: preferredApiToken || undefined,
            checkinEnabled: true,
            extraConfig,
            isPinned: false,
            sortOrder: await getNextAccountSortOrder(),
          },
          insertErrorMessage: 'account create failed',
          loadErrorMessage: 'account create failed',
        });
        accountId = created.id;
      }

      const result = await db
        .select()
        .from(schema.accounts)
        .where(eq(schema.accounts.id, accountId!))
        .get();
      if (!result) {
        return { success: false, message: 'account create failed' };
      }

      await convergeAccountMutation({
        accountId: result.id,
        preferredApiToken,
        defaultTokenSource: 'sync',
        upstreamTokens: apiTokens,
        refreshBalance: true,
        refreshModels: true,
        rebuildRoutes: true,
        continueOnError: true,
      });

      const account = await db
        .select()
        .from(schema.accounts)
        .where(eq(schema.accounts.id, result.id))
        .get();
      return {
        success: true,
        account,
        apiTokenFound: !!preferredApiToken,
        tokenCount: apiTokens.length,
        reusedAccount: !!existing,
      };
    },
  );

  // Verify credentials against a site.
  app.post<{ Body: unknown }>(
    '/api/accounts/verify-token',
    { preHandler: [limitAccountVerifyToken] },
    async (request, reply) => {
      const parsedBody = parseAccountVerifyTokenPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      const { siteId, platformUserId } = parsedBody.data;
      const accessToken = (parsedBody.data.accessToken || '').trim();
      const credentialMode = resolveRequestedCredentialMode(
        parsedBody.data.credentialMode,
      );
      const site = await db
        .select()
        .from(schema.sites)
        .where(eq(schema.sites.id, siteId))
        .get();
      if (!site) return { success: false, message: 'site not found' };

      const adapter = getAdapter(site.platform);
      if (!adapter)
        return { success: false, message: `不支持的平台: ${site.platform}` };

      const normalizedPlatform = String(
        adapter.platformName || site.platform || '',
      )
        .trim()
        .toLowerCase();
      const parsedPlatformUserId =
        typeof platformUserId === 'number' &&
        Number.isFinite(platformUserId) &&
        platformUserId > 0
          ? Math.trunc(platformUserId)
          : undefined;
      const hasProvidedUserId = parsedPlatformUserId !== undefined;
      const skipRawShieldDetection =
        normalizedPlatform === 'new-api';
      const diagnoseVerificationFailure = async (
        options: { useApiEndpointPool?: boolean } = {},
      ): Promise<VerifyFailureReason> => {
        const parseFailureReason = (
          bodyText: string,
          contentType: string,
        ): VerifyFailureReason => {
          const text = bodyText || '';
          const ct = (contentType || '').toLowerCase();
          if (
            !skipRawShieldDetection &&
            ct.includes('text/html') &&
            /var\s+arg1\s*=|acw_sc__v2|cdn_sec_tc|<script/i.test(text)
          ) {
            return 'shield-blocked';
          }

          try {
            const body = JSON.parse(text) as any;
            const message =
              typeof body?.message === 'string' ? body.message : '';
            const userIdReason = resolveUserIdFailureReason(
              message,
              hasProvidedUserId,
            );
            if (userIdReason) return userIdReason;
            if (
              !skipRawShieldDetection &&
              /shield|challenge|captcha|acw_sc__v2|arg1/i.test(message)
            ) {
              return 'shield-blocked';
            }
          } catch {}

          return null;
        };

        try {
          const { fetch } = await import('undici');
          const candidates = new Set<string>();
          const raw = accessToken.startsWith('Bearer ')
            ? accessToken.slice(7).trim()
            : accessToken;
          if (raw) {
            if (raw.includes('=')) candidates.add(raw);
            candidates.add(`session=${raw}`);
            candidates.add(`token=${raw}`);
          }

          const diagnosticUserId = hasProvidedUserId
            ? String(parsedPlatformUserId)
            : '0';
          const headerVariants: Record<string, string>[] = [
            {
              Authorization: `Bearer ${accessToken}`,
              'Content-Type': 'application/json',
              'New-Api-User': diagnosticUserId,
            },
          ];

          for (const cookie of candidates) {
            headerVariants.push({
              Cookie: cookie,
              'Content-Type': 'application/json',
              'X-Requested-With': 'XMLHttpRequest',
              ...(hasProvidedUserId
                ? { 'New-Api-User': diagnosticUserId }
                : {}),
            });
          }

          const tryBaseUrl = async (
            baseUrl: string,
          ): Promise<VerifyFailureReason> => {
            let sawNetworkError = false;
            let sawResponse = false;
            for (const headers of headerVariants) {
              try {
                const testRes = await fetch(
                  `${baseUrl.replace(/\/+$/, '')}/api/user/self`,
                  withSiteRecordProxyRequestInit(site, {
                    headers,
                    signal: AbortSignal.timeout(ACCOUNT_VERIFY_DIAG_TIMEOUT_MS),
                  }),
                );
                sawResponse = true;
                const bodyText = await testRes.text();
                const contentType = testRes.headers.get('content-type') || '';
                const reason = parseFailureReason(bodyText, contentType);
                if (reason) return reason;
              } catch {
                sawNetworkError = true;
              }
            }
            if (sawNetworkError && !sawResponse) {
              throw new Error(`diagnostic request timed out for ${baseUrl}`);
            }
            return null;
          };

          if (options.useApiEndpointPool) {
            const diagnosticBaseUrl = await requireSiteApiBaseUrl(site);
            return await tryBaseUrl(diagnosticBaseUrl);
          }

          return await tryBaseUrl(site.url);
        } catch {}

        return null;
      };
      const buildVerificationFailureResponse = (
        failureReason: VerifyFailureReason,
      ) => {
        if (failureReason === 'needs-user-id') {
          return {
            success: false,
            needsUserId: true,
            message:
              'This site requires a user ID. Please fill in your site user ID.',
          };
        }

        if (failureReason === 'invalid-user-id') {
          return {
            success: false,
            invalidUserId: true,
            message:
              'The provided user ID does not match this token. Please check your site user ID.',
          };
        }

        if (failureReason === 'shield-blocked') {
          return {
            success: false,
            shieldBlocked: true,
            message:
              'This site is shielded by anti-bot challenge. Create an API key on the target site and import that key.',
          };
        }

        return null;
      };

      if (
        !hasProvidedUserId &&
        (normalizedPlatform === 'new-api')
      ) {
        const preflightReason = await diagnoseVerificationFailure({
          useApiEndpointPool: credentialMode === 'apikey',
        });
        if (preflightReason === 'needs-user-id') {
          return buildVerificationFailureResponse(preflightReason);
        }
      }

      if (credentialMode === 'apikey') {
        try {
          const models = await getModelsWithSiteApiEndpointPool(
            site,
            adapter,
            accessToken,
            parsedPlatformUserId,
          );
          const availableModels = Array.isArray(models)
            ? models.filter(
                (item) => typeof item === 'string' && item.trim().length > 0,
              )
            : [];
          if (availableModels.length === 0) {
            return {
              success: false,
              message: 'API Key 验证失败：未获取到可用模型',
            };
          }
          return {
            success: true,
            tokenType: 'apikey',
            modelCount: availableModels.length,
            models: availableModels.slice(0, 10),
          };
        } catch (err) {
          const errMessage = err instanceof Error ? err.message : String(err);
          if (isVerificationTimeoutError(err)) {
            const failure = buildVerificationFailureResponse(
              await diagnoseVerificationFailure({
                useApiEndpointPool: true,
              }),
            );
            if (failure) return failure;
          }
          return {
            success: false,
            message: errMessage || 'API Key 验证失败',
          };
        }
      }

      let result: any;
      try {
        result = await withTimeout(
          () =>
            adapter.verifyToken(site.url, accessToken, parsedPlatformUserId),
          ACCOUNT_VERIFY_TIMEOUT_MS,
          `Token verification timed out (${Math.max(1, Math.round(ACCOUNT_VERIFY_TIMEOUT_MS / 1000))}s)`,
        );
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        if (isVerificationTimeoutError(err)) {
          const failure = buildVerificationFailureResponse(
            await diagnoseVerificationFailure(),
          );
          if (failure) return failure;
        }
        return {
          success: false,
          message: appendSessionTokenRebindHint(
            errMessage || 'Token 验证失败',
          ),
        };
      }

      if (result.tokenType === 'session') {
        return {
          success: true,
          tokenType: 'session',
          userInfo: result.userInfo,
          balance: result.balance,
          apiToken: result.apiToken,
        };
      }

      if (result.tokenType === 'apikey') {
        if (credentialMode === 'session') {
          return {
            success: false,
            message:
              '当前凭证是 API Key，请切换到 API Key 模式，或改用 Session Token',
          };
        }
        return {
          success: true,
          tokenType: 'apikey',
          modelCount: result.models?.length || 0,
          models: result.models?.slice(0, 10),
        };
      }

      // Try to explain unknown failures: missing user id vs anti-bot challenge page.
      const detectVerifyFailureReason =
        async (): Promise<VerifyFailureReason> => {
          const parseFailureReason = (
            bodyText: string,
            contentType: string,
          ): VerifyFailureReason => {
            const text = bodyText || '';
            const ct = (contentType || '').toLowerCase();
            if (
              !skipRawShieldDetection &&
              ct.includes('text/html') &&
              /var\s+arg1\s*=|acw_sc__v2|cdn_sec_tc|<script/i.test(text)
            ) {
              return 'shield-blocked';
            }

            try {
              const body = JSON.parse(text) as any;
              const message =
                typeof body?.message === 'string' ? body.message : '';
              const userIdReason = resolveUserIdFailureReason(
                message,
                hasProvidedUserId,
              );
              if (userIdReason) return userIdReason;
              if (
                !skipRawShieldDetection &&
                /shield|challenge|captcha|acw_sc__v2|arg1/i.test(message)
              ) {
                return 'shield-blocked';
              }
            } catch {}

            return null;
          };

          try {
            const { fetch } = await import('undici');
            const candidates = new Set<string>();
            const raw = accessToken.startsWith('Bearer ')
              ? accessToken.slice(7).trim()
              : accessToken;
            if (raw) {
              if (raw.includes('=')) candidates.add(raw);
              candidates.add(`session=${raw}`);
              candidates.add(`token=${raw}`);
            }

            const diagnosticUserId = hasProvidedUserId
              ? String(parsedPlatformUserId)
              : '0';
            const headerVariants: Record<string, string>[] = [
              {
                Authorization: `Bearer ${accessToken}`,
                'Content-Type': 'application/json',
                'New-Api-User': diagnosticUserId,
              },
            ];

            for (const cookie of candidates) {
              headerVariants.push({
                Cookie: cookie,
                'Content-Type': 'application/json',
                'X-Requested-With': 'XMLHttpRequest',
                ...(hasProvidedUserId
                  ? { 'New-Api-User': diagnosticUserId }
                  : {}),
              });
            }

            for (const headers of headerVariants) {
              try {
                const testRes = await fetch(
                  `${site.url}/api/user/self`,
                  withSiteRecordProxyRequestInit(site, {
                    headers,
                    signal: AbortSignal.timeout(ACCOUNT_VERIFY_DIAG_TIMEOUT_MS),
                  }),
                );
                const bodyText = await testRes.text();
                const contentType = testRes.headers.get('content-type') || '';
                const reason = parseFailureReason(bodyText, contentType);
                if (reason) return reason;
              } catch {}
            }
          } catch {}

          return null;
        };

      const failureReason = await detectVerifyFailureReason();
      if (failureReason === 'needs-user-id') {
        return {
          success: false,
          needsUserId: true,
          message:
            'This site requires a user ID. Please fill in your site user ID.',
        };
      }

      if (failureReason === 'invalid-user-id') {
        return {
          success: false,
          invalidUserId: true,
          message:
            'The provided user ID does not match this token. Please check your site user ID.',
        };
      }

      if (failureReason === 'shield-blocked') {
        return {
          success: false,
          shieldBlocked: true,
          message:
            'This site is shielded by anti-bot challenge. Create an API key on the target site and import that key.',
        };
      }

      return {
        success: false,
        message:
          credentialMode === 'session'
            ? 'Session Token 验证失败'
            : 'Token invalid: cannot use it as session cookie or API key',
      };
    },
  );

  app.post<{ Params: { id: string }; Body: unknown }>(
    '/api/accounts/:id/rebind-session',
    async (request, reply) => {
      const parsedBody = parseAccountRebindSessionPayload(request.body);
      if (!parsedBody.success) {
        return reply
          .code(400)
          .send({ success: false, message: parsedBody.error });
      }

      const accountId = Number.parseInt(request.params.id, 10);
      if (!Number.isFinite(accountId) || accountId <= 0) {
        return reply
          .code(400)
          .send({ success: false, message: '账号 ID 无效' });
      }

      const nextAccessToken = (parsedBody.data.accessToken || '').trim();
      if (!nextAccessToken) {
        return reply
          .code(400)
          .send({ success: false, message: '请提供新的 Session Token' });
      }

      const row = await db
        .select()
        .from(schema.accounts)
        .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
        .where(eq(schema.accounts.id, accountId))
        .get();
      if (!row) {
        return reply.code(404).send({ success: false, message: '账号不存在' });
      }

      const account = row.accounts;
      const site = row.sites;
      const adapter = getAdapter(site.platform);
      if (!adapter) {
        return reply
          .code(400)
          .send({
            success: false,
            message: `platform not supported: ${site.platform}`,
          });
      }

      const bodyPlatformUserId = Number.parseInt(
        String(parsedBody.data.platformUserId ?? ''),
        10,
      );
      const candidatePlatformUserId =
        Number.isFinite(bodyPlatformUserId) && bodyPlatformUserId > 0
          ? bodyPlatformUserId
          : resolvePlatformUserId(account.extraConfig, account.username);

      let verifyResult: any;
      try {
        verifyResult = await withAccountProxyOverride(
          getProxyUrlFromExtraConfig(account.extraConfig),
          () =>
            adapter.verifyToken(
              site.url,
              nextAccessToken,
              candidatePlatformUserId,
            ),
        );
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        return reply.code(400).send({
          success: false,
          message: appendSessionTokenRebindHint(
            errMessage || 'Token 验证失败',
          ),
        });
      }

      if (verifyResult?.tokenType !== 'session') {
        return reply.code(400).send({
          success: false,
          message: '新的 Token 验证失败：请提供可用的 Session Token',
        });
      }

      const nextUsernameRaw =
        typeof verifyResult?.userInfo?.username === 'string'
          ? verifyResult.userInfo.username.trim()
          : '';
      const nextUsername = nextUsernameRaw || account.username || '';
      const inferredPlatformUserId = resolvePlatformUserId(
        account.extraConfig,
        nextUsername,
      );
      const resolvedPlatformUserId =
        Number.isFinite(bodyPlatformUserId) && bodyPlatformUserId > 0
          ? bodyPlatformUserId
          : inferredPlatformUserId;
      const nextApiToken =
        typeof verifyResult?.apiToken === 'string' &&
        verifyResult.apiToken.trim().length > 0
          ? verifyResult.apiToken.trim()
          : account.apiToken || '';

      const updates: Record<string, unknown> = {
        accessToken: nextAccessToken,
        status: 'active',
        updatedAt: new Date().toISOString(),
      };
      if (nextUsername) {
        updates.username = nextUsername;
      }
      if (nextApiToken) {
        updates.apiToken = nextApiToken;
      }
      const extraConfigPatch: Record<string, unknown> = {
        credentialMode: 'session',
      };
      if (resolvedPlatformUserId) {
        extraConfigPatch.platformUserId = resolvedPlatformUserId;
      }
      if ((site.platform || '').toLowerCase() === 'sub2api') {
        const existingManagedAuth = getSub2ApiAuthFromExtraConfig(
          account.extraConfig,
        );
        const requestedRefreshToken = normalizeManagedRefreshToken(
          parsedBody.data.refreshToken,
        );
        const requestedTokenExpiresAt = normalizeManagedTokenExpiresAt(
          parsedBody.data.tokenExpiresAt,
        );
        const nextRefreshToken =
          requestedRefreshToken || existingManagedAuth?.refreshToken;
        const nextTokenExpiresAt =
          requestedTokenExpiresAt ?? existingManagedAuth?.tokenExpiresAt;
        if (nextRefreshToken) {
          extraConfigPatch.sub2apiAuth = nextTokenExpiresAt
            ? {
                refreshToken: nextRefreshToken,
                tokenExpiresAt: nextTokenExpiresAt,
              }
            : { refreshToken: nextRefreshToken };
        }
      }
      // Rebind with a fresh session token invalidates the previously issued
      // NewAPI management token (it was derived from the old session). Clear it
      // so the next balance refresh re-issues one from the new session token
      // instead of failing with "invalid access token" and re-degrading.
      extraConfigPatch.newApiManagedAuth = undefined;
      updates.extraConfig = mergeAccountExtraConfig(
        account.extraConfig,
        extraConfigPatch,
      );

      await db
        .update(schema.accounts)
        .set(updates)
        .where(eq(schema.accounts.id, accountId))
        .run();

      await convergeAccountMutation({
        accountId,
        preferredApiToken: nextApiToken,
        defaultTokenSource: 'sync',
        refreshBalance: true,
        refreshModels: true,
        rebuildRoutes: true,
        continueOnError: true,
      });

      const latest = await db
        .select()
        .from(schema.accounts)
        .where(eq(schema.accounts.id, accountId))
        .get();
      return {
        success: true,
        account: latest,
        tokenType: 'session',
        credentialMode: 'session',
        capabilities: latest
          ? buildCapabilitiesForAccount(latest, site)
          : buildCapabilitiesFromCredentialMode('session', true),
        apiTokenFound: !!nextApiToken,
      };
    },
  );

  // Add an account (manual credential input)
  app.post<{ Body: unknown }>('/api/accounts', async (request, reply) => {
    const parsedBody = parseAccountCreatePayload(request.body);
    if (!parsedBody.success) {
      return reply
        .code(400)
        .send({ success: false, message: parsedBody.error });
    }

    const body = parsedBody.data;
    const site = await db
      .select()
      .from(schema.sites)
      .where(eq(schema.sites.id, body.siteId))
      .get();
    if (!site) {
      return reply
        .code(400)
        .send({ success: false, message: 'site not found' });
    }

    const adapter = getAdapter(site.platform);
    if (!adapter) {
      return reply
        .code(400)
        .send({
          success: false,
          message: `platform not supported: ${site.platform}`,
        });
    }

    const explicitBatchTokens = parseBatchApiKeys(body.accessTokens);
    const credentialMode =
      explicitBatchTokens.length > 0
        ? 'apikey'
        : resolveRequestedCredentialMode(body.credentialMode);
    const requestedTokens =
      explicitBatchTokens.length > 0
        ? explicitBatchTokens
        : resolveRequestedCreateTokens(body, credentialMode);
    if (requestedTokens.length === 0) {
      return reply.code(400).send({ success: false, message: '请填写 Token' });
    }

    if (credentialMode === 'apikey' && requestedTokens.length > 1) {
      const items: Array<Record<string, unknown>> = [];
      let createdCount = 0;

      for (const [index, token] of requestedTokens.entries()) {
        try {
          const created = await createManualAccount({
            body,
            site,
            adapter,
            credentialMode,
            rawAccessToken: token,
            usernameOverride:
              buildBatchApiKeyConnectionName(
                body.username,
                index,
                requestedTokens.length,
              ) || undefined,
          });
          createdCount += 1;
          items.push({
            index,
            status: 'created',
            id: created.account.id,
            username: created.account.username || null,
            queued: created.queued === true,
            message: created.message || null,
            modelCount: created.modelCount || 0,
          });
        } catch (error) {
          const errorMessage = error instanceof Error ? error.message : String(error);
          const requiresVerification = error instanceof Error && 'requiresVerification' in error
            ? (error as Error & { requiresVerification?: boolean }).requiresVerification === true
            : false;
          items.push({
            index,
            status: 'failed',
            message: errorMessage || '创建失败',
            requiresVerification,
          });
        }
      }

      if (createdCount === 0) {
        return reply.code(400).send({
          success: false,
          batch: true,
          totalCount: requestedTokens.length,
          createdCount: 0,
          failedCount: requestedTokens.length,
          message: `批量添加失败（0/${requestedTokens.length}）`,
          items,
        });
      }

      return {
        success: true,
        batch: true,
        totalCount: requestedTokens.length,
        createdCount,
        failedCount: requestedTokens.length - createdCount,
        message: `批量添加完成：成功 ${createdCount}，失败 ${requestedTokens.length - createdCount}`,
        items,
      };
    }

    try {
      const created = await createManualAccount({
        body,
        site,
        adapter,
        credentialMode,
        rawAccessToken: requestedTokens[0]!,
      });
      return {
        ...created.account,
        tokenType: created.tokenType,
        credentialMode: resolveStoredCredentialMode(created.account),
        capabilities: buildCapabilitiesForAccount(created.account, site),
        modelCount: created.modelCount,
        apiTokenFound: created.apiTokenFound,
        usernameDetected: created.usernameDetected,
        queued: created.queued,
        jobId: created.jobId,
        message: created.message,
      };
    } catch (err) {
      const errMessage = err instanceof Error ? err.message : String(err);
      const requiresVerification = err instanceof Error && 'requiresVerification' in err
        ? (err as Error & { requiresVerification?: boolean }).requiresVerification === true
        : false;
      return reply.code(400).send({
        success: false,
        requiresVerification,
        message:
          credentialMode !== 'apikey'
            ? appendSessionTokenRebindHint(errMessage || 'Token 验证失败')
            : errMessage || 'API Key 验证失败',
      });
    }
  });

  // Update an account
  app.put<{ Params: { id: string }; Body: unknown }>(
    '/api/accounts/:id',
    async (request, reply) => {
      const id = parsePositiveIntParam(request.params.id);
      if (id === null) {
        return reply.code(400).send({ message: 'Invalid account id' });
      }
      const parsedBody = parseAccountUpdatePayload(request.body);
      if (!parsedBody.success) {
        return reply.code(400).send({ message: parsedBody.error });
      }
      const body = parsedBody.data as Record<string, unknown>;
      const row = await db
        .select()
        .from(schema.accounts)
        .innerJoin(schema.sites, eq(schema.accounts.siteId, schema.sites.id))
        .where(eq(schema.accounts.id, id))
        .get();
      if (!row) {
        return reply.code(404).send({ message: 'account not found' });
      }
      const account = row.accounts;
      const site = row.sites;
      const updates: any = {};
      for (const key of [
        'username',
        'accessToken',
        'apiToken',
        'status',
        'checkinEnabled',
        'unitCost',
        'extraConfig',
      ]) {
        if (body[key] === undefined) continue;
        if (key === 'extraConfig') {
          updates.extraConfig = normalizeExtraConfigInput(body.extraConfig);
          if (updates.extraConfig === undefined) continue;
        } else {
          updates[key] = body[key];
        }
      }

      const wantsManagedSub2ApiAuthPatch =
        Object.prototype.hasOwnProperty.call(body, 'refreshToken') ||
        Object.prototype.hasOwnProperty.call(body, 'tokenExpiresAt');
      const isSub2ApiSite = (site.platform || '').toLowerCase() === 'sub2api';
      if (
        wantsManagedSub2ApiAuthPatch &&
        isSub2ApiSite
      ) {
        const baseExtraConfig =
          typeof updates.extraConfig === 'string'
            ? updates.extraConfig
            : account.extraConfig;
        const existingManagedAuth =
          getSub2ApiAuthFromExtraConfig(baseExtraConfig);

        const nextRefreshToken = Object.prototype.hasOwnProperty.call(
          body,
          'refreshToken',
        )
          ? normalizeManagedRefreshToken(body.refreshToken)
          : existingManagedAuth?.refreshToken;
        const nextTokenExpiresAt = Object.prototype.hasOwnProperty.call(
          body,
          'tokenExpiresAt',
        )
          ? normalizeManagedTokenExpiresAt(body.tokenExpiresAt)
          : existingManagedAuth?.tokenExpiresAt;

        updates.extraConfig = mergeAccountExtraConfig(baseExtraConfig, {
          sub2apiAuth: nextRefreshToken
            ? nextTokenExpiresAt
              ? {
                  refreshToken: nextRefreshToken,
                  tokenExpiresAt: nextTokenExpiresAt,
                }
              : { refreshToken: nextRefreshToken }
            : undefined,
        });
      }

      if (body.isPinned !== undefined) {
        const normalizedPinned = normalizePinnedFlag(body.isPinned);
        if (normalizedPinned === null) {
          return reply
            .code(400)
            .send({ message: 'Invalid isPinned value. Expected boolean.' });
        }
        updates.isPinned = normalizedPinned;
      }

      if (body.sortOrder !== undefined) {
        const normalizedSortOrder = normalizeSortOrder(body.sortOrder);
        if (normalizedSortOrder === null) {
          return reply
            .code(400)
            .send({
              message:
                'Invalid sortOrder value. Expected non-negative integer.',
            });
        }
        updates.sortOrder = normalizedSortOrder;
      }

      if (Object.prototype.hasOwnProperty.call(body, 'platformUserId')) {
        const baseExtraConfig =
          typeof updates.extraConfig === 'string'
            ? updates.extraConfig
            : account.extraConfig;
        const rawPlatformUserId = body.platformUserId;
        let nextPlatformUserId: number | undefined;
        if (
          rawPlatformUserId === null ||
          rawPlatformUserId === '' ||
          rawPlatformUserId === undefined
        ) {
          nextPlatformUserId = undefined;
        } else if (
          typeof rawPlatformUserId === 'number' &&
          Number.isFinite(rawPlatformUserId) &&
          rawPlatformUserId > 0
        ) {
          nextPlatformUserId = Math.trunc(rawPlatformUserId);
        } else {
          return reply
            .code(400)
            .send({ message: 'Invalid platformUserId value. Expected positive integer or null.' });
        }
        updates.extraConfig = mergeAccountExtraConfig(baseExtraConfig, {
          platformUserId: nextPlatformUserId,
        });
      }

      const nextAccessToken =
        typeof updates.accessToken === 'string'
          ? updates.accessToken
          : account.accessToken;
      const nextApiToken = Object.prototype.hasOwnProperty.call(
        updates,
        'apiToken',
      )
        ? updates.apiToken
        : account.apiToken;
      const nextExtraConfig =
        typeof updates.extraConfig === 'string'
          ? updates.extraConfig
          : account.extraConfig;
      const explicitNextMode =
        getCredentialModeFromExtraConfig(nextExtraConfig);
      const nextCredentialMode =
        explicitNextMode && explicitNextMode !== 'auto'
          ? explicitNextMode
          : hasSessionTokenValue(nextAccessToken)
            ? 'session'
            : 'apikey';
      const nextStatus =
        typeof updates.status === 'string' && updates.status.trim()
          ? updates.status.trim()
          : account.status || 'active';
      // Only a REAL credential change should trigger upstream model discovery:
      // the edit panel always sends accessToken/apiToken/refreshToken/
      // tokenExpiresAt keys (null when untouched), so key presence alone turned
      // every metadata save into a 10-16s model refresh + route rebuild. Compare
      // values against the stored account instead.
      const credentialValueChanged =
        (typeof updates.accessToken === 'string'
          && updates.accessToken.trim().length > 0
          && updates.accessToken.trim() !== (account.accessToken || '').trim())
        || (Object.prototype.hasOwnProperty.call(updates, 'apiToken')
          && String(updates.apiToken ?? '').trim() !== String(account.apiToken ?? '').trim())
        || (isSub2ApiSite
          && wantsManagedSub2ApiAuthPatch
          && (
            String(normalizeManagedRefreshToken(body.refreshToken) ?? '').trim()
              !== String(getSub2ApiAuthFromExtraConfig(account.extraConfig)?.refreshToken ?? '').trim()
            || (normalizeManagedTokenExpiresAt(body.tokenExpiresAt) ?? null)
              !== (getSub2ApiAuthFromExtraConfig(account.extraConfig)?.tokenExpiresAt ?? null)
          ));
      const isExpiredApiKeyAccount =
        account.status === 'expired' &&
        nextCredentialMode === 'apikey' &&
        nextStatus !== 'disabled';
      // Re-submitting a credential for an already-expired account is an explicit
      // retry signal even when the value is unchanged (e.g. the user pastes the
      // same key again to force a re-check), so keep the old synchronous
      // recovery behaviour for that case.
      const isExpiredCredentialRetry =
        account.status === 'expired' &&
        nextStatus !== 'disabled' &&
        (
          (Object.prototype.hasOwnProperty.call(body, 'apiToken')
            && typeof body.apiToken === 'string'
            && body.apiToken.trim().length > 0)
          || (typeof updates.accessToken === 'string'
            && updates.accessToken.trim().length > 0)
        );
      const needsModelRefresh =
        credentialValueChanged ||
        isExpiredCredentialRetry ||
        Object.prototype.hasOwnProperty.call(body, 'extraConfig');
      const shouldAttemptExpiredApiKeyRecovery =
        isExpiredApiKeyAccount && needsModelRefresh;

      const { account: updatedAccount } = await applyAccountUpdateWorkflow({
        accountId: id,
        updates,
        preferredApiToken:
          nextCredentialMode !== 'apikey' ? nextApiToken : null,
        refreshModels: needsModelRefresh,
        preserveExpiredStatus: isExpiredApiKeyAccount,
        allowInactiveModelRefresh: shouldAttemptExpiredApiKeyRecovery,
        reactivateAfterSuccessfulModelRefresh:
          shouldAttemptExpiredApiKeyRecovery,
        continueOnError: true,
        // Metadata edits converge in the background; recovery flows stay
        // synchronous so the caller learns whether the new key works.
        deferConvergence: needsModelRefresh && !shouldAttemptExpiredApiKeyRecovery,
      });

      return updatedAccount;
    },
  );

  // Delete an account
  app.delete<{ Params: { id: string } }>(
    '/api/accounts/:id',
    async (request, reply) => {
      const id = parseInt(request.params.id);
      if (!Number.isFinite(id) || id <= 0) {
        return reply.code(400).send({ message: 'Invalid account id' });
      }
      const existing = await db.select({ id: schema.accounts.id })
        .from(schema.accounts).where(eq(schema.accounts.id, id)).get();
      if (!existing) {
        return reply.code(404).send({ message: 'Account not found' });
      }
      await db.delete(schema.accounts).where(eq(schema.accounts.id, id)).run();
      await rebuildRoutesBestEffort();
      return { success: true };
    },
  );

  app.post<{ Body: unknown }>('/api/accounts/batch', async (request, reply) => {
    const parsedBody = parseAccountBatchPayload(request.body);
    if (!parsedBody.success) {
      return reply.code(400).send({ message: parsedBody.error });
    }

    const ids = normalizeBatchIds(parsedBody.data.ids);
    const action = String(parsedBody.data.action || '').trim();
    if (ids.length === 0) {
      return reply.code(400).send({ message: 'ids is required' });
    }
    if (!['enable', 'disable', 'delete', 'refreshBalance'].includes(action)) {
      return reply.code(400).send({ message: 'Invalid action' });
    }

    const successIds: number[] = [];
    const failedItems: Array<{ id: number; message: string }> = [];
    let shouldRebuildRoutes = false;

    if (action === 'refreshBalance') {
      // External API calls — cannot batch, keep sequential loop.
      for (const id of ids) {
        try {
          const result = await refreshBalance(id);
          if (!result) {
            failedItems.push({ id, message: 'Account not found or balance refresh unsupported' });
            continue;
          }
          successIds.push(id);
        } catch (error) {
          const errorMessage = error instanceof Error ? error.message : String(error);
          failedItems.push({ id, message: errorMessage || 'Batch operation failed' });
        }
      }
    } else {
      // Bulk existence check: one query instead of N.
      const existingRows = await db
        .select({ id: schema.accounts.id })
        .from(schema.accounts)
        .where(inArray(schema.accounts.id, ids))
        .all();
      const existingIdSet = new Set(existingRows.map((r: any) => Number(r.id)));
      for (const id of ids) {
        if (!existingIdSet.has(id)) {
          failedItems.push({ id, message: 'Account not found' });
        }
      }
      const foundIds = ids.filter((id) => existingIdSet.has(id));

      if (foundIds.length > 0) {
        if (action === 'delete') {
          await db.delete(schema.accounts)
            .where(inArray(schema.accounts.id, foundIds))
            .run();
          shouldRebuildRoutes = true;
        } else {
          const nextStatus = action === 'enable' ? 'active' : 'disabled';
          await db.update(schema.accounts)
            .set({ status: nextStatus, updatedAt: new Date().toISOString() })
            .where(inArray(schema.accounts.id, foundIds))
            .run();
        }
        successIds.push(...foundIds);
      }
    }

    if (shouldRebuildRoutes) {
      await rebuildRoutesBestEffort();
    }

    return {
      success: true,
      successIds,
      failedItems,
    };
  });

  registerAccountHealthRoutes(app);

  // Refresh balance for an account
  app.post<{ Params: { id: string } }>(
    '/api/accounts/:id/balance',
    async (request, reply) => {
      const id = parsePositiveIntParam(request.params.id);
      if (id === null) {
        return reply.code(400).send({ message: 'Invalid account id' });
      }
      try {
        const result = await refreshBalance(id);
        if (!result) {
          reply.code(404);
          return { message: 'account not found or platform not supported' };
        }
        return result;
      } catch (err) {
        const errMessage = err instanceof Error ? err.message : String(err);
        reply.code(400);
        return { message: errMessage || 'failed to fetch balance' };
      }
    },
  );

  registerAccountModelRoutes(app);
}
