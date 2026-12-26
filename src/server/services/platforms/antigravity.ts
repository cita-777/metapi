import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { stripTrailingSlashes } from '../../../shared/urlNormalization.js';
import { assertModelResponseSuccess } from './modelPages.js';
import { BasePlatformAdapter, emptyBalance, type BalanceInfo, type CheckinResult, type UserInfo } from './base.js';
import {
  ANTIGRAVITY_CLIENT_METADATA,
  ANTIGRAVITY_GOOGLE_API_CLIENT,
  ANTIGRAVITY_UPSTREAM_BASE_URL,
  ANTIGRAVITY_USER_AGENT,
} from '../oauth/antigravityProvider.js';

export function extractAntigravityModelIds(payload: unknown): string[] {
  assertModelResponseSuccess(payload);
  if (!payload || typeof payload !== 'object') return [];
  const record = payload as { models?: unknown };
  if (record.models && typeof record.models === 'object' && !Array.isArray(record.models)) {
    return Object.keys(record.models).map((name) => name.trim()).filter(Boolean);
  }
  if (!Array.isArray(record.models)) return [];
  return record.models.flatMap((item) => {
    if (typeof item === 'string') {
      const trimmed = item.trim();
      return trimmed ? [trimmed] : [];
    }
    if (!item || typeof item !== 'object' || Array.isArray(item)) return [];
    const value = item as { id?: unknown; name?: unknown };
    const id = typeof value.id === 'string'
      ? value.id.trim()
      : (typeof value.name === 'string' ? value.name.trim() : '');
    return id ? [id] : [];
  });
}

export class AntigravityAdapter extends BasePlatformAdapter {
  readonly platformName = 'antigravity';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  override async login(_baseUrl: string, _username: string, _password: string) {
    return { success: false, message: '该平台不支持账号密码登录' };
  }

  override async getUserInfo(_baseUrl: string, _accessToken: string): Promise<UserInfo | null> {
    return null;
  }

  async checkin(_baseUrl: string, _accessToken: string): Promise<CheckinResult> {
    return { success: false, message: '该平台不支持签到' };
  }

  async getBalance(_baseUrl: string, _accessToken: string): Promise<BalanceInfo> {
    return emptyBalance();
  }

  async getModels(baseUrl: string, accessToken: string): Promise<string[]> {
    try {
      const payload = await this.fetchJson<{ models?: unknown }>(
        `${stripTrailingSlashes(baseUrl || ANTIGRAVITY_UPSTREAM_BASE_URL)}/v1internal:fetchAvailableModels`,
        {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            Accept: 'application/json',
            'User-Agent': ANTIGRAVITY_USER_AGENT,
            'X-Goog-Api-Client': ANTIGRAVITY_GOOGLE_API_CLIENT,
            'Client-Metadata': ANTIGRAVITY_CLIENT_METADATA,
          },
          body: JSON.stringify({}),
        },
      );
      return extractAntigravityModelIds(payload);
    } catch {
      return [];
    }
  }
}
