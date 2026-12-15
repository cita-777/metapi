import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { fetchOneApiNotice, parseOneApiBalance } from './oneApiProtocol.js';
import { OneHubAdapter } from './oneHub.js';
import type { BalanceInfo, CheckinResult, SiteAnnouncement } from './base.js';

export class DoneHubAdapter extends OneHubAdapter {
  override readonly supportsCheckin: boolean = false;
  readonly platformName: string = 'done-hub';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  // DoneHub deployments generally do not expose /api/user/checkin.
  // Mark as unsupported so higher-level logic records it as skipped instead of failed.
  override async checkin(_baseUrl: string, _accessToken: string): Promise<CheckinResult> {
    return { success: false, message: 'checkin endpoint not found' };
  }

  // DoneHub reports `quota` as remaining balance and `used_quota` as spent amount.
  // Sum them to get the total quota instead of subtracting used from quota.
  override async getBalance(baseUrl: string, accessToken: string): Promise<BalanceInfo> {
    const res = await this.fetchJson<any>(`${baseUrl}/api/user/self`, {
      headers: { Authorization: `Bearer ${accessToken}` },
    });
    return parseOneApiBalance(res?.data ?? res, 500_000, 'remaining');
  }

  override async getSiteAnnouncements(baseUrl: string, _accessToken: string): Promise<SiteAnnouncement[]> {
    return fetchOneApiNotice(this.fetchJson.bind(this), baseUrl);
  }

  // getModels is inherited from OneHubAdapter which already has /api/available_model fallback.
  // No need to override here — OneHub's implementation handles this correctly.
}
