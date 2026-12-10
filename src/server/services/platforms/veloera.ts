import { BasePlatformAdapter, CheckinResult, BalanceInfo } from './base.js';
import { checkinOneApi, fetchOneApiModels, parseOneApiBalance } from './oneApiProtocol.js';

export class VeloeraAdapter extends BasePlatformAdapter {
  override readonly supportsCheckin: boolean = true;
  readonly platformName = 'veloera';

  async detect(url: string): Promise<boolean> {
    try {
      const res = await this.fetchJson<any>(`${url}/api/status`);
      return res?.success === true && (
        res?.data?.system_name?.toLowerCase().includes('veloera') ||
        res?.data?.version?.includes('veloera')
      );
    } catch {
      return false;
    }
  }

  private veloeraHeaders(accessToken: string, userId?: number): Record<string, string> {
    const headers: Record<string, string> = { Authorization: `Bearer ${accessToken}` };
    if (userId) {
      const value = String(userId);
      headers['Veloera-User'] = value;
      headers['New-API-User'] = value;
      headers['User-id'] = value;
    }
    return headers;
  }

  async checkin(baseUrl: string, accessToken: string, platformUserId?: number): Promise<CheckinResult> {
    return checkinOneApi(this.fetchJson.bind(this), baseUrl, this.veloeraHeaders(accessToken, platformUserId));
  }

  async getBalance(baseUrl: string, accessToken: string, platformUserId?: number): Promise<BalanceInfo> {
    const res = await this.fetchJson<any>(`${baseUrl}/api/user/self`, {
      headers: this.veloeraHeaders(accessToken, platformUserId),
    });
    return parseOneApiBalance(res?.data, 1_000_000, 'total');
  }

  async getModels(
    baseUrl: string,
    apiToken: string,
    _platformUserId?: number,
    contextSourceScope?: string,
  ): Promise<string[]> {
    return fetchOneApiModels(this.fetchJson.bind(this), baseUrl, apiToken, contextSourceScope);
  }
}
