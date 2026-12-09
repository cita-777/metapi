import { asNonEmptyString } from '../../shared/values.js';
import { sleep } from '../../shared/async.js';
import { fetch } from 'undici';
import { withExplicitProxyRequestInit } from '../siteProxy.js';
import {
  extractCodeAssistDefaultTierId,
  extractCodeAssistProjectId,
  parseTokenExpiresAt,
  type GoogleOAuthTokenPayload,
  type LoadCodeAssistPayload,
  type OnboardUserPayload,
} from './providerPayload.js';
import type { OAuthProviderDefinition } from './providers.js';

export const ANTIGRAVITY_OAUTH_PROVIDER = 'antigravity';
export const ANTIGRAVITY_AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth';
export const ANTIGRAVITY_TOKEN_URL = 'https://oauth2.googleapis.com/token';
export const ANTIGRAVITY_USERINFO_URL = 'https://www.googleapis.com/oauth2/v1/userinfo?alt=json';
export const ANTIGRAVITY_CLIENT_ID = '1071006060591-tmhssin2h21lcre235vtolojh4g403ep.apps.googleusercontent.com';
export const ANTIGRAVITY_CLIENT_SECRET = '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';
export const ANTIGRAVITY_LOOPBACK_CALLBACK_PORT = 51121;
export const ANTIGRAVITY_LOOPBACK_CALLBACK_PATH = '/oauth-callback';
export const ANTIGRAVITY_LOOPBACK_REDIRECT_URI = `http://localhost:${ANTIGRAVITY_LOOPBACK_CALLBACK_PORT}${ANTIGRAVITY_LOOPBACK_CALLBACK_PATH}`;
export const ANTIGRAVITY_UPSTREAM_BASE_URL = 'https://cloudcode-pa.googleapis.com';
export const ANTIGRAVITY_DAILY_UPSTREAM_BASE_URL = 'https://daily-cloudcode-pa.googleapis.com';
export const ANTIGRAVITY_SANDBOX_DAILY_UPSTREAM_BASE_URL = 'https://daily-cloudcode-pa.sandbox.googleapis.com';
export const ANTIGRAVITY_GOOGLE_API_CLIENT = 'google-cloud-sdk vscode_cloudshelleditor/0.1';
export const ANTIGRAVITY_USER_AGENT = 'google-api-nodejs-client/9.15.1';
export const ANTIGRAVITY_MODELS_USER_AGENT = 'antigravity/1.19.6 darwin/arm64';
export const ANTIGRAVITY_CLIENT_METADATA = '{"ideType":"IDE_UNSPECIFIED","platform":"PLATFORM_UNSPECIFIED","pluginType":"GEMINI"}';
export const ANTIGRAVITY_INTERNAL_API_VERSION = 'v1internal';
export const ANTIGRAVITY_ONBOARD_POLL_INTERVAL_MS = 2_000;
export const ANTIGRAVITY_ONBOARD_MAX_ATTEMPTS = 5;

const ANTIGRAVITY_SCOPES = [
  'https://www.googleapis.com/auth/cloud-platform',
  'https://www.googleapis.com/auth/userinfo.email',
  'https://www.googleapis.com/auth/userinfo.profile',
  'https://www.googleapis.com/auth/cclog',
  'https://www.googleapis.com/auth/experimentsandconfigs',
];

function buildAntigravityMetadata() {
  return {
    ideType: 'ANTIGRAVITY',
    platform: 'PLATFORM_UNSPECIFIED',
    pluginType: 'GEMINI',
  };
}

async function callAntigravityInternalApi<T>(
  accessToken: string,
  method: 'loadCodeAssist' | 'onboardUser',
  body: Record<string, unknown>,
  proxyUrl?: string | null,
): Promise<T | undefined> {
  const response = await fetch(
    `${ANTIGRAVITY_UPSTREAM_BASE_URL}/${ANTIGRAVITY_INTERNAL_API_VERSION}:${method}`,
    withExplicitProxyRequestInit(proxyUrl, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        Accept: 'application/json',
        'Content-Type': 'application/json',
        'User-Agent': ANTIGRAVITY_USER_AGENT,
        'X-Goog-Api-Client': ANTIGRAVITY_GOOGLE_API_CLIENT,
        'Client-Metadata': ANTIGRAVITY_CLIENT_METADATA,
      },
      body: JSON.stringify(body),
    }),
  );
  if (!response.ok) return undefined;
  return response.json() as Promise<T>;
}

async function postAntigravityToken(
  body: URLSearchParams,
  proxyUrl?: string | null,
) {
  const response = await fetch(ANTIGRAVITY_TOKEN_URL, withExplicitProxyRequestInit(proxyUrl, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json',
    },
    body: body.toString(),
  }));
  if (!response.ok) {
    const text = await response.text().catch(() => '');
    throw new Error(text || `antigravity token exchange failed with status ${response.status}`);
  }
  const payload = await response.json() as GoogleOAuthTokenPayload;
  const accessToken = asNonEmptyString(payload.access_token);
  if (!accessToken) {
    throw new Error('antigravity token exchange response missing access token');
  }
  return {
    accessToken,
    refreshToken: asNonEmptyString(payload.refresh_token),
    tokenExpiresAt: parseTokenExpiresAt(payload.expires_in, payload.expiry),
    providerData: {
      tokenType: asNonEmptyString(payload.token_type),
      scope: asNonEmptyString(payload.scope),
    },
  };
}

async function fetchAntigravityUserEmail(
  accessToken: string,
  proxyUrl?: string | null,
): Promise<string | undefined> {
  const response = await fetch(ANTIGRAVITY_USERINFO_URL, withExplicitProxyRequestInit(proxyUrl, {
    headers: {
      Authorization: `Bearer ${accessToken}`,
      Accept: 'application/json',
    },
  }));
  if (!response.ok) return undefined;
  const payload = await response.json() as { email?: unknown };
  return asNonEmptyString(payload.email);
}

async function fetchAntigravityProjectId(
  accessToken: string,
  proxyUrl?: string | null,
): Promise<string | undefined> {
  const metadata = buildAntigravityMetadata();
  const payload = await callAntigravityInternalApi<LoadCodeAssistPayload>(
    accessToken,
    'loadCodeAssist',
    { metadata },
    proxyUrl,
  );
  if (!payload) return undefined;

  const discoveredFromLoad = extractCodeAssistProjectId(payload);
  if (discoveredFromLoad) {
    return discoveredFromLoad;
  }

  const tierId = extractCodeAssistDefaultTierId(payload);
  for (let attempt = 0; attempt < ANTIGRAVITY_ONBOARD_MAX_ATTEMPTS; attempt += 1) {
    const onboardPayload = await callAntigravityInternalApi<OnboardUserPayload>(
      accessToken,
      'onboardUser',
      {
        tierId,
        metadata,
      },
      proxyUrl,
    );
    if (!onboardPayload) return undefined;
    if (onboardPayload.done === true) {
      return extractCodeAssistProjectId(onboardPayload.response);
    }
    if ((attempt + 1) < ANTIGRAVITY_ONBOARD_MAX_ATTEMPTS) {
      await sleep(ANTIGRAVITY_ONBOARD_POLL_INTERVAL_MS);
    }
  }

  return undefined;
}

export const antigravityOauthProvider: OAuthProviderDefinition = {
  metadata: {
    provider: ANTIGRAVITY_OAUTH_PROVIDER,
    label: 'Antigravity',
    platform: 'antigravity',
    enabled: true,
    loginType: 'oauth',
    requiresProjectId: false,
    supportsDirectAccountRouting: true,
    supportsCloudValidation: true,
    supportsNativeProxy: true,
  },
  site: {
    name: 'Google Antigravity OAuth',
    url: ANTIGRAVITY_UPSTREAM_BASE_URL,
    platform: 'antigravity',
  },
  loopback: {
    host: '127.0.0.1',
    port: ANTIGRAVITY_LOOPBACK_CALLBACK_PORT,
    path: ANTIGRAVITY_LOOPBACK_CALLBACK_PATH,
    redirectUri: ANTIGRAVITY_LOOPBACK_REDIRECT_URI,
  },
  buildAuthorizationUrl: async ({ state, redirectUri }) => {
    const params = new URLSearchParams({
      client_id: ANTIGRAVITY_CLIENT_ID,
      redirect_uri: redirectUri,
      response_type: 'code',
      access_type: 'offline',
      prompt: 'consent',
      scope: ANTIGRAVITY_SCOPES.join(' '),
      state,
    });
    return `${ANTIGRAVITY_AUTH_URL}?${params.toString()}`;
  },
  exchangeAuthorizationCode: async ({ code, redirectUri, proxyUrl }) => {
    const token = await postAntigravityToken(new URLSearchParams({
      code,
      client_id: ANTIGRAVITY_CLIENT_ID,
      client_secret: ANTIGRAVITY_CLIENT_SECRET,
      redirect_uri: redirectUri,
      grant_type: 'authorization_code',
    }), proxyUrl);
    const email = await fetchAntigravityUserEmail(token.accessToken, proxyUrl);
    const projectId = await fetchAntigravityProjectId(token.accessToken, proxyUrl);
    return {
      ...token,
      email,
      accountKey: email,
      accountId: email,
      projectId,
    };
  },
  refreshAccessToken: async ({ refreshToken, oauth, proxyUrl }) => {
    const token = await postAntigravityToken(new URLSearchParams({
      client_id: ANTIGRAVITY_CLIENT_ID,
      client_secret: ANTIGRAVITY_CLIENT_SECRET,
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
    }), proxyUrl);
    const email = await fetchAntigravityUserEmail(token.accessToken, proxyUrl);
    return {
      ...token,
      email,
      accountKey: email,
      accountId: email,
      projectId: oauth?.projectId ?? await fetchAntigravityProjectId(token.accessToken, proxyUrl),
    };
  },
  buildProxyHeaders: () => ({
    'User-Agent': ANTIGRAVITY_USER_AGENT,
    'X-Goog-Api-Client': ANTIGRAVITY_GOOGLE_API_CLIENT,
    'Client-Metadata': ANTIGRAVITY_CLIENT_METADATA,
  }),
};
