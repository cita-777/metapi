import { asNonEmptyString } from '../../shared/values.js';
import { fetch } from 'undici';
import { config } from '../../config.js';
import { withExplicitProxyRequestInit } from '../siteProxy.js';
import { parseTokenExpiresAt } from './providerPayload.js';
import { createPkceChallenge } from './sessionStore.js';
import type { OAuthProviderDefinition } from './providers.js';

export const CLAUDE_OAUTH_PROVIDER = 'claude';
export const CLAUDE_AUTH_URL = 'https://claude.ai/oauth/authorize';
export const CLAUDE_TOKEN_URL = 'https://api.anthropic.com/v1/oauth/token';
export const CLAUDE_CLIENT_ID = config.claudeClientId;
export const CLAUDE_LOOPBACK_CALLBACK_PORT = 54545;
export const CLAUDE_LOOPBACK_CALLBACK_PATH = '/callback';
export const CLAUDE_LOOPBACK_REDIRECT_URI = `http://localhost:${CLAUDE_LOOPBACK_CALLBACK_PORT}${CLAUDE_LOOPBACK_CALLBACK_PATH}`;
export const CLAUDE_UPSTREAM_BASE_URL = 'https://api.anthropic.com';
export const CLAUDE_DEFAULT_ANTHROPIC_VERSION = '2023-06-01';

function requireClaudeClientId(): string {
  if (!CLAUDE_CLIENT_ID) {
    throw new Error('CLAUDE_CLIENT_ID is not configured');
  }
  return CLAUDE_CLIENT_ID;
}

type ClaudeTokenResponse = {
  access_token?: unknown;
  refresh_token?: unknown;
  token_type?: unknown;
  expires_in?: unknown;
  organization?: {
    uuid?: unknown;
    name?: unknown;
  };
  account?: {
    uuid?: unknown;
    email_address?: unknown;
  };
};

function parseClaudeTokenPayload(payload: unknown) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    throw new Error('claude token exchange returned invalid payload');
  }
  const body = payload as ClaudeTokenResponse;
  const accessToken = asNonEmptyString(body.access_token);
  if (!accessToken) {
    throw new Error('claude token exchange response missing access token');
  }
  return {
    accessToken,
    refreshToken: asNonEmptyString(body.refresh_token),
    tokenExpiresAt: parseTokenExpiresAt(body.expires_in),
    email: asNonEmptyString(body.account?.email_address),
    accountId: asNonEmptyString(body.account?.uuid),
    accountKey: asNonEmptyString(body.account?.uuid) || asNonEmptyString(body.account?.email_address),
    providerData: {
      organizationId: asNonEmptyString(body.organization?.uuid),
      organizationName: asNonEmptyString(body.organization?.name),
    },
  };
}

async function postClaudeToken(
  body: Record<string, unknown>,
  proxyUrl?: string | null,
) {
  const response = await fetch(CLAUDE_TOKEN_URL, withExplicitProxyRequestInit(proxyUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(body),
  }));
  if (!response.ok) {
    const text = await response.text().catch(() => '');
    throw new Error(text || `claude token exchange failed with status ${response.status}`);
  }
  return parseClaudeTokenPayload(await response.json());
}

export const claudeOauthProvider: OAuthProviderDefinition = {
  metadata: {
    provider: CLAUDE_OAUTH_PROVIDER,
    label: 'Claude',
    platform: 'claude',
    enabled: true,
    loginType: 'oauth',
    requiresProjectId: false,
    supportsDirectAccountRouting: true,
    supportsCloudValidation: true,
    supportsNativeProxy: true,
  },
  site: {
    name: 'Anthropic Claude OAuth',
    url: CLAUDE_UPSTREAM_BASE_URL,
    platform: 'claude',
  },
  loopback: {
    host: '127.0.0.1',
    port: CLAUDE_LOOPBACK_CALLBACK_PORT,
    path: CLAUDE_LOOPBACK_CALLBACK_PATH,
    redirectUri: CLAUDE_LOOPBACK_REDIRECT_URI,
  },
  buildAuthorizationUrl: async ({ state, redirectUri, codeVerifier }) => {
    const params = new URLSearchParams({
      code: 'true',
      client_id: requireClaudeClientId(),
      response_type: 'code',
      redirect_uri: redirectUri,
      scope: 'org:create_api_key user:profile user:inference',
      code_challenge: await createPkceChallenge(codeVerifier),
      code_challenge_method: 'S256',
      state,
    });
    return `${CLAUDE_AUTH_URL}?${params.toString()}`;
  },
  exchangeAuthorizationCode: async ({ code, state, redirectUri, codeVerifier, proxyUrl }) => {
    return postClaudeToken({
      code,
      state,
      grant_type: 'authorization_code',
      client_id: requireClaudeClientId(),
      redirect_uri: redirectUri,
      code_verifier: codeVerifier,
    }, proxyUrl);
  },
  refreshAccessToken: async ({ refreshToken, proxyUrl }) => {
    return postClaudeToken({
      client_id: requireClaudeClientId(),
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    }, proxyUrl);
  },
  buildProxyHeaders: () => ({
    'anthropic-version': CLAUDE_DEFAULT_ANTHROPIC_VERSION,
  }),
};
