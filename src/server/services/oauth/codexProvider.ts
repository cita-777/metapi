import { asNonEmptyString } from '../../shared/values.js';
import { withTimeout } from '../../shared/async.js';
import { getHeaderValue } from '../../shared/headers.js';
import { fetch } from 'undici';
import { decodeOauthJwtClaims } from './providerPayload.js';
import { config } from '../../config.js';
import { inferCodexOfficialOriginator } from '../../shared/codexClientFamily.js';
import { withExplicitProxyRequestInit } from '../siteProxy.js';
import { createPkceChallenge } from './sessionStore.js';
import type { OAuthProviderDefinition } from './providers.js';

export const CODEX_OAUTH_PROVIDER = 'codex';
export const CODEX_AUTH_URL = 'https://auth.openai.com/oauth/authorize';
export const CODEX_TOKEN_URL = 'https://auth.openai.com/oauth/token';
const CODEX_TOKEN_TIMEOUT_MS = 12_000;
export const CODEX_TOKEN_TIMEOUT_MESSAGE = `Codex 令牌交换超时（${CODEX_TOKEN_TIMEOUT_MS / 1000} 秒），请检查此连接使用的代理`;
export const CODEX_CLIENT_ID = config.codexClientId;
export const CODEX_LOOPBACK_CALLBACK_PATH = '/auth/callback';
export const CODEX_LOOPBACK_CALLBACK_PORT = 1455;
export const CODEX_LOOPBACK_REDIRECT_URI = `http://localhost:${CODEX_LOOPBACK_CALLBACK_PORT}${CODEX_LOOPBACK_CALLBACK_PATH}`;
export const CODEX_UPSTREAM_BASE_URL = 'https://chatgpt.com/backend-api/codex';

function requireCodexClientId(): string {
  if (!CODEX_CLIENT_ID) {
    throw new Error('未配置 CODEX_CLIENT_ID，请检查服务端环境变量');
  }
  return CODEX_CLIENT_ID;
}

export type CodexTokenExchangeResult = {
  accessToken: string;
  refreshToken: string;
  idToken: string;
  accountId?: string;
  email?: string;
  planType?: string;
  tokenExpiresAt: number;
};

export async function buildCodexAuthorizationUrl(input: {
  state: string;
  redirectUri: string;
  codeVerifier: string;
}): Promise<string> {
  const params = new URLSearchParams({
    client_id: requireCodexClientId(),
    response_type: 'code',
    redirect_uri: input.redirectUri,
    scope: 'openid email profile offline_access',
    state: input.state,
    code_challenge: await createPkceChallenge(input.codeVerifier),
    code_challenge_method: 'S256',
    prompt: 'login',
    id_token_add_organizations: 'true',
    codex_cli_simplified_flow: 'true',
  });
  return `${CODEX_AUTH_URL}?${params.toString()}`;
}

function parseTokenResponsePayload(payload: unknown): CodexTokenExchangeResult {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('Codex 令牌交换返回了无效响应');
  }
  const body = payload as Record<string, unknown>;
  const accessToken = asNonEmptyString(body.access_token);
  const refreshToken = asNonEmptyString(body.refresh_token);
  const idToken = asNonEmptyString(body.id_token);
  const expiresIn = typeof body.expires_in === 'number' && Number.isFinite(body.expires_in)
    ? Math.trunc(body.expires_in)
    : (typeof body.expires_in === 'string' ? Number.parseInt(body.expires_in.trim(), 10) : NaN);
  if (!accessToken || !refreshToken || !idToken || !Number.isFinite(expiresIn) || expiresIn <= 0) {
    throw new Error('Codex 令牌交换响应缺少必要字段');
  }
  const claims = decodeOauthJwtClaims(idToken);
  const accountId = asNonEmptyString(claims?.['https://api.openai.com/auth']?.chatgpt_account_id);
  if (!accountId) {
    throw new Error('Codex 令牌交换响应缺少 chatgpt_account_id');
  }
  return {
    accessToken,
    refreshToken,
    idToken,
    accountId,
    email: asNonEmptyString(claims?.email),
    planType: asNonEmptyString(claims?.['https://api.openai.com/auth']?.chatgpt_plan_type),
    tokenExpiresAt: Date.now() + expiresIn * 1000,
  };
}

async function exchangeCodexToken(
  form: URLSearchParams,
  proxyUrl?: string | null,
): Promise<CodexTokenExchangeResult> {
  const controller = new AbortController();
  return withTimeout(async () => {
    const response = await fetch(CODEX_TOKEN_URL, withExplicitProxyRequestInit(proxyUrl, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
      },
      body: form.toString(),
    })).catch(() => {
      throw new Error('Codex 令牌交换失败，请检查此连接使用的代理');
    });
    if (!response.ok) {
      void response.body?.cancel().catch(() => {});
      throw new Error(`Codex 令牌交换失败（HTTP ${response.status}）`);
    }
    return parseTokenResponsePayload(await response.json().catch(() => null));
  }, CODEX_TOKEN_TIMEOUT_MS, CODEX_TOKEN_TIMEOUT_MESSAGE).finally(() => controller.abort());
}

export async function exchangeCodexAuthorizationCode(input: {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  proxyUrl?: string | null;
}): Promise<CodexTokenExchangeResult> {
  return exchangeCodexToken(new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: requireCodexClientId(),
    code: input.code,
    redirect_uri: input.redirectUri,
    code_verifier: input.codeVerifier,
  }), input.proxyUrl);
}

export async function refreshCodexTokens(
  refreshToken: string,
  proxyUrl?: string | null,
): Promise<CodexTokenExchangeResult> {
  return exchangeCodexToken(new URLSearchParams({
    client_id: requireCodexClientId(),
    grant_type: 'refresh_token',
    refresh_token: refreshToken,
    scope: 'openid profile email',
  }), proxyUrl);
}

export const codexOauthProvider: OAuthProviderDefinition = {
  metadata: {
    provider: CODEX_OAUTH_PROVIDER,
    label: 'Codex',
    platform: 'codex',
    enabled: true,
    loginType: 'oauth',
    requiresProjectId: false,
    supportsDirectAccountRouting: true,
    supportsCloudValidation: true,
    supportsNativeProxy: true,
  },
  site: {
    name: 'ChatGPT Codex OAuth',
    url: CODEX_UPSTREAM_BASE_URL,
    platform: 'codex',
  },
  loopback: {
    host: '127.0.0.1',
    port: CODEX_LOOPBACK_CALLBACK_PORT,
    path: CODEX_LOOPBACK_CALLBACK_PATH,
    redirectUri: CODEX_LOOPBACK_REDIRECT_URI,
  },
  buildAuthorizationUrl: ({ state, redirectUri, codeVerifier }) => buildCodexAuthorizationUrl({
    state,
    redirectUri,
    codeVerifier,
  }),
  exchangeAuthorizationCode: async ({ code, redirectUri, codeVerifier, proxyUrl }) => {
    const exchange = await exchangeCodexAuthorizationCode({
      code,
      redirectUri,
      codeVerifier,
      proxyUrl,
    });
    return {
      accessToken: exchange.accessToken,
      refreshToken: exchange.refreshToken,
      tokenExpiresAt: exchange.tokenExpiresAt,
      email: exchange.email,
      accountId: exchange.accountId,
      accountKey: exchange.accountId,
      planType: exchange.planType,
      idToken: exchange.idToken,
    };
  },
  refreshAccessToken: async ({ refreshToken, proxyUrl }) => {
    const refreshed = await refreshCodexTokens(refreshToken, proxyUrl);
    return {
      accessToken: refreshed.accessToken,
      refreshToken: refreshed.refreshToken,
      tokenExpiresAt: refreshed.tokenExpiresAt,
      email: refreshed.email,
      accountId: refreshed.accountId,
      accountKey: refreshed.accountId,
      planType: refreshed.planType,
      idToken: refreshed.idToken,
    };
  },
  buildProxyHeaders: ({ oauth, downstreamHeaders }) => {
    const accountId = oauth.accountId || oauth.accountKey;
    const originator = inferCodexOfficialOriginator(downstreamHeaders)
      || getHeaderValue(downstreamHeaders, 'originator', { trimNames: false })
      || 'codex_cli_rs';
    const headers: Record<string, string> = {
      Originator: originator,
    };
    if (accountId) {
      headers['Chatgpt-Account-Id'] = accountId;
    }
    return headers;
  },
};
