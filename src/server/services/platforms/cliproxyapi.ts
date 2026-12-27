import { detectPlatformByUrlHint } from '../../../shared/platformIdentity.js';
import { fetch } from 'undici';
import {
  StandardApiProviderAdapterBase,
  normalizePlatformBaseUrl,
  resolveVersionedModelsUrl,
} from './standardApiProvider.js';

export class CliProxyApiAdapter extends StandardApiProviderAdapterBase {
  readonly platformName = 'cliproxyapi';
  protected override loginUnsupportedMessage = 'CLIProxyAPI 不支持账号密码登录';
  protected override checkinUnsupportedMessage = 'CLIProxyAPI 不支持签到';

  async detect(url: string, { allowPortHint = true } = {}): Promise<boolean> {
    // 远端端口仅作兜底，避免在站点标题识别前抢先命中。
    if (detectPlatformByUrlHint(url, { allowRemoteCliProxyPort: allowPortHint }) === this.platformName) {
      return true;
    }

    try {
      const base = normalizePlatformBaseUrl(url);
      const res = await fetch(`${base}/v0/management/openai-compatibility`, {
        method: 'GET',
        signal: AbortSignal.timeout(5000),
      });

      const hasCpaHeaders = Boolean(
        res.headers.get('x-cpa-version')
        || res.headers.get('x-cpa-commit')
        || res.headers.get('x-cpa-build-date'),
      );
      if (hasCpaHeaders) {
        return res.status === 200 || res.status === 401 || res.status === 403;
      }

      if (res.status === 200) {
        const payload = await res.json().catch(() => null);
        if (payload && typeof payload === 'object') {
          return Object.prototype.hasOwnProperty.call(payload, 'openai-compatibility');
        }
      }

      return false;
    } catch {
      return false;
    }
  }

  async getModels(baseUrl: string, apiToken: string, _platformUserId?: number, contextSourceScope?: string): Promise<string[]> {
    return this.fetchModelsFromStandardEndpoint({
      baseUrl,
      headers: { Authorization: `Bearer ${apiToken}` },
      resolveUrl: resolveVersionedModelsUrl,
      contextSourceScope,
    });
  }
}
