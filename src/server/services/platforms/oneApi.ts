import { ApiTokenInfo, selectApiTokenKey, BasePlatformAdapter, CheckinResult, BalanceInfo, CreateApiTokenOptions } from './base.js';
import {
  buildOneApiTokenPayload,
  checkinOneApi,
  fetchOneApiModels,
  normalizeOneApiTokenKey,
  normalizeOneApiTokens,
  parseOneApiBalance,
  readOneApiGroupMapKeys,
  readOneApiTokenItems,
  resolveGroupFetchErrorMessage,
} from './oneApiProtocol.js';

export class OneApiAdapter extends BasePlatformAdapter {
  override readonly supportsCheckin: boolean = true;
  readonly platformName: string = 'one-api';

  async detect(url: string): Promise<boolean> {
    try {
      const res = await this.fetchJson<any>(`${url}/api/status`);
      return res?.success === true && !res?.data?.system_name;
    } catch {
      return false;
    }
  }

  async checkin(baseUrl: string, accessToken: string): Promise<CheckinResult> {
    return checkinOneApi(this.fetchJson.bind(this), baseUrl, { Authorization: `Bearer ${accessToken}` });
  }

  async getBalance(baseUrl: string, accessToken: string): Promise<BalanceInfo> {
    const res = await this.fetchJson<any>(`${baseUrl}/api/user/self`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    return parseOneApiBalance(res?.data, 500_000, 'total');
  }

  async getModels(
    baseUrl: string,
    apiToken: string,
    _platformUserId?: number,
    contextSourceScope?: string,
  ): Promise<string[]> {
    return fetchOneApiModels(this.fetchJson.bind(this), baseUrl, apiToken, contextSourceScope);
  }

  async getApiTokens(baseUrl: string, accessToken: string): Promise<ApiTokenInfo[]> {
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/?p=0&size=100`, {
        headers: { Authorization: `Bearer ${accessToken}` },
      });

      return normalizeOneApiTokens(readOneApiTokenItems(res) ?? [], ['group', 'token_group']);
    } catch {
      return [];
    }
  }

  async getApiToken(baseUrl: string, accessToken: string): Promise<string | null> {
    const tokens = await this.getApiTokens(baseUrl, accessToken);
    return selectApiTokenKey(tokens);
  }

  async getUserGroups(baseUrl: string, accessToken: string): Promise<string[]> {
    const headers = { Authorization: `Bearer ${accessToken}` };
    const extractGroupKeys = (payload: any): string[] => {
      if (payload && typeof payload === 'object' && payload?.success === false) return [];
      const source = payload?.data || payload;
      if (!source || typeof source !== 'object') return [];
      return readOneApiGroupMapKeys(source);
    };
    let terminalError: string | null = null;

    for (const endpoint of ['/api/user_group_map', '/api/user/self/groups']) {
      try {
        const payload = await this.fetchJson<any>(baseUrl + endpoint, { headers });
        if (payload?.success === false) terminalError = resolveGroupFetchErrorMessage(payload);
        const keys = extractGroupKeys(payload);
        if (keys.length > 0) return Array.from(new Set(keys));
      } catch {
        // 分组端点因部署而异，继续请求下一个。
      }
    }

    if (terminalError) {
      throw new Error(terminalError);
    }

    return ['default'];
  }

  async createApiToken(
    baseUrl: string,
    accessToken: string,
    _platformUserId?: number,
    options?: CreateApiTokenOptions,
  ): Promise<boolean> {
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${accessToken}` },
        body: JSON.stringify(buildOneApiTokenPayload(options)),
      });
      return !!res?.success;
    } catch {
      return false;
    }
  }

  async deleteApiToken(
    baseUrl: string,
    accessToken: string,
    tokenKey: string,
  ): Promise<boolean> {
    const targetKey = normalizeOneApiTokenKey(tokenKey);
    if (!targetKey) return false;

    const headers = { Authorization: `Bearer ${accessToken}` };
    let tokenId: number | null = null;
    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/?p=0&size=100`, { headers });
      const items = (() => {
        if (Array.isArray(res?.data)) return res.data;
        if (Array.isArray(res?.data?.items)) return res.data.items;
        if (Array.isArray(res?.items)) return res.items;
        return [];
      })();
      for (const item of items) {
        const key = normalizeOneApiTokenKey(item?.key);
        const id = Number.parseInt(String(item?.id), 10);
        if (key && key === targetKey && Number.isFinite(id)) {
          tokenId = id;
          break;
        }
      }
    } catch {
      return false;
    }

    if (!tokenId) return true;

    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/${tokenId}`, {
        method: 'DELETE',
        headers,
      });
      if (res?.success) return true;
    } catch {}

    try {
      const res = await this.fetchJson<any>(`${baseUrl}/api/token/${tokenId}/`, {
        method: 'DELETE',
        headers,
      });
      return !!res?.success;
    } catch {
      return false;
    }
  }
}
