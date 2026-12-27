import type { PlatformAdapter } from './base.js';
import { NewApiAdapter } from './newApi.js';
import { Sub2ApiAdapter } from './sub2api.js';
import { OpenAiAdapter } from './openai.js';
import { OpenRouterAdapter } from './openrouter.js';
import { OrcaRouterAdapter } from './orcarouter.js';
import { CheaperInferenceAdapter } from './cheaperinference.js';
import { NodecodeAdapter } from './nodecode.js';
import { TrustedRouterAdapter } from './trustedrouter.js';
import { CodexAdapter } from './codex.js';
import { ClaudeAdapter } from './claude.js';
import { GeminiAdapter } from './gemini.js';
import { AntigravityAdapter } from './antigravity.js';
import { CliProxyApiAdapter } from './cliproxyapi.js';
import { detectPlatformByTitle } from './titleHint.js';
import { detectPlatformByUrlHint, normalizePlatformAlias, shouldSkipPlatformProbe } from '../../../shared/platformIdentity.js';

const adapters: PlatformAdapter[] = [
  // Specific forks before generic adapters for better auto-detection.
  new OpenAiAdapter(),
  new CodexAdapter(),
  new ClaudeAdapter(),
  new GeminiAdapter(),
  new AntigravityAdapter(),
  new CliProxyApiAdapter(),
  new OpenRouterAdapter(),
  new OrcaRouterAdapter(),
  new CheaperInferenceAdapter(),
  new NodecodeAdapter(),
  new TrustedRouterAdapter(),
  new NewApiAdapter(),
  new Sub2ApiAdapter(),
];

export function listRegisteredPlatforms(): string[] {
  return adapters.map((adapter) => adapter.platformName);
}

export function getAdapter(platform: string): PlatformAdapter | undefined {
  const normalized = normalizePlatformAlias(platform);
  return adapters.find((a) => a.platformName === normalized);
}

type PlatformDetection = { adapter: PlatformAdapter; primaryUrl?: string };

export async function detectPlatform(url: string): Promise<PlatformDetection | undefined> {
  async function fromHint(platform: string): Promise<PlatformDetection | undefined> {
    const adapter = getAdapter(platform);
    if (!adapter) return undefined;
    return { adapter, primaryUrl: await adapter.resolvePrimaryUrl?.(url) };
  }

  const urlHint = detectPlatformByUrlHint(url);
  if (urlHint) return fromHint(urlHint);
  if (shouldSkipPlatformProbe(url)) return undefined;

  const titleHint = await detectPlatformByTitle(url);
  if (titleHint === 'retired') return undefined;
  if (titleHint === 'sub2api') return fromHint(titleHint);

  for (const adapter of adapters) {
    if (adapter.detectPrimaryUrl) {
      const primaryUrl = await adapter.detectPrimaryUrl(url);
      if (primaryUrl) return { adapter, primaryUrl };
    } else if (await adapter.detect(url, { allowPortHint: !titleHint })) {
      return { adapter };
    }
  }

  return titleHint ? fromHint(titleHint) : undefined;
}
