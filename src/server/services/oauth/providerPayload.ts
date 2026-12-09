export type GoogleOAuthTokenPayload = {
  access_token?: unknown;
  refresh_token?: unknown;
  token_type?: unknown;
  expires_in?: unknown;
  scope?: unknown;
  expiry?: unknown;
};

export type LoadCodeAssistPayload = {
  cloudaicompanionProject?: unknown;
  allowedTiers?: unknown;
};

export type OnboardUserPayload = {
  done?: unknown;
  response?: unknown;
};

export function parseTokenExpiresAt(expiresIn: unknown, expiry?: unknown): number | undefined {
  const seconds = typeof expiresIn === 'string' ? Number.parseInt(expiresIn.trim(), 10) : expiresIn;
  if (typeof seconds === 'number' && Number.isFinite(seconds) && seconds > 0) {
    return Date.now() + Math.trunc(seconds) * 1000;
  }
  if (typeof expiry === 'string') {
    const parsed = Date.parse(expiry);
    if (!Number.isNaN(parsed)) return parsed;
  }
  return undefined;
}

export function extractCodeAssistProjectId(payload: unknown): string | undefined {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload) || !('cloudaicompanionProject' in payload)) {
    return undefined;
  }
  const project = payload.cloudaicompanionProject;
  const id = project && typeof project === 'object' && !Array.isArray(project) && 'id' in project
    ? project.id
    : project;
  return typeof id === 'string' ? id.trim() || undefined : undefined;
}

export function extractCodeAssistDefaultTierId(payload: LoadCodeAssistPayload): string {
  if (Array.isArray(payload.allowedTiers)) {
    for (const tier of payload.allowedTiers) {
      if (!tier || typeof tier !== 'object' || Array.isArray(tier)) continue;
      if (tier.isDefault === true && typeof tier.id === 'string') {
        const id = tier.id.trim();
        if (id) return id;
      }
    }
  }
  return 'legacy-tier';
}

type OauthJwtClaims = {
  email?: unknown;
  'https://api.openai.com/auth'?: {
    chatgpt_account_id?: unknown;
    chatgpt_plan_type?: unknown;
    chatgpt_subscription_active_start?: unknown;
    chatgpt_subscription_active_until?: unknown;
  };
};

export function decodeOauthJwtClaims(token?: string): OauthJwtClaims | null {
  if (!token) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    const payload: unknown = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
    return payload;
  } catch {
    return null;
  }
}
