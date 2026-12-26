import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { BasePlatformAdapter, emptyBalance, type BalanceInfo, type CheckinResult, type UserInfo } from './base.js';

export class CodexAdapter extends BasePlatformAdapter {
  readonly platformName = 'codex';

  async detect(url: string): Promise<boolean> {
    return detectPlatformByUrlHint(url) === this.platformName;
  }

  override async login(_baseUrl: string, _username: string, _password: string) {
    return { success: false as const, message: 'Codex 请使用 OAuth 授权登录' };
  }

  override async getUserInfo(_baseUrl: string, _accessToken: string): Promise<UserInfo | null> {
    return null;
  }

  async checkin(_baseUrl: string, _accessToken: string): Promise<CheckinResult> {
    return { success: false, message: 'Codex OAuth 连接不支持签到' };
  }

  async getBalance(_baseUrl: string, _accessToken: string): Promise<BalanceInfo> {
    return emptyBalance();
  }

  async getModels(_baseUrl: string, _token: string): Promise<string[]> {
    return [];
  }
}
