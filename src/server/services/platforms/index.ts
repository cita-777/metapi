import type { PlatformAdapter } from './base.js';
import { AnyRouterAdapter } from './anyrouter.js';
import { NewApiAdapter } from './newApi.js';
import { OneApiAdapter } from './oneApi.js';
import { VeloeraAdapter } from './veloera.js';
import { OneHubAdapter } from './oneHub.js';
import { DoneHubAdapter } from './doneHub.js';
import { Sub2ApiAdapter } from './sub2api.js';
import { OpenAiAdapter } from './openai.js';
import { OrcaRouterAdapter } from './orcarouter.js';
import { CheaperInferenceAdapter } from './cheaperinference.js';
import { NodecodeAdapter } from './nodecode.js';
import { HopscotchAdapter } from './hopscotch.js';
import { CodexAdapter } from './codex.js';
import { ClaudeAdapter } from './claude.js';
import { GeminiAdapter } from './gemini.js';
import { GeminiCliAdapter } from './geminiCli.js';
import { AntigravityAdapter } from './antigravity.js';
import { CliProxyApiAdapter } from './cliproxyapi.js';
import { detectPlatformByTitle } from './titleHint.js';
import { detectPlatformByUrlHint, normalizePlatformAlias } from '../../../shared/platformIdentity.js';

const adapters: PlatformAdapter[] = [
  // Specific forks before generic adapters for better auto-detection.
  new OpenAiAdapter(),
  new CodexAdapter(),
  new ClaudeAdapter(),
  new GeminiAdapter(),
  new GeminiCliAdapter(),
  new AntigravityAdapter(),
  new CliProxyApiAdapter(),
  new OrcaRouterAdapter(),
  new CheaperInferenceAdapter(),
  new NodecodeAdapter(),
  new HopscotchAdapter(),
  new AnyRouterAdapter(),
  new DoneHubAdapter(),
  new OneHubAdapter(),
  new VeloeraAdapter(),
  new NewApiAdapter(),
  new Sub2ApiAdapter(),
  new OneApiAdapter(),
];

export function listRegisteredPlatforms(): string[] {
  return adapters.map((adapter) => adapter.platformName);
}

function normalizePlatform(platform: string): string {
  return normalizePlatformAlias(platform);
}

export function getAdapter(platform: string): PlatformAdapter | undefined {
  const normalized = normalizePlatform(platform);
  return adapters.find((a) => a.platformName === normalized);
}

const titleFirstPlatforms = new Set<string>([
  'anyrouter',
  'done-hub',
  'one-hub',
  'veloera',
  'sub2api',
]);

type PlatformDetection = { adapter: PlatformAdapter; primaryUrl?: string };

export async function detectPlatform(url: string): Promise<PlatformDetection | undefined> {
  async function fromHint(platform: string): Promise<PlatformDetection | undefined> {
    const adapter = getAdapter(platform);
    if (!adapter) return undefined;
    return { adapter, primaryUrl: await adapter.resolvePrimaryUrl?.(url) };
  }

  const urlHint = detectPlatformByUrlHint(url);
  if (urlHint) return fromHint(urlHint);

  const titleHint = await detectPlatformByTitle(url);
  if (titleHint && titleFirstPlatforms.has(titleHint)) return fromHint(titleHint);

  for (const adapter of adapters) {
    if (adapter.detectPrimaryUrl) {
      const primaryUrl = await adapter.detectPrimaryUrl(url);
      if (primaryUrl) return { adapter, primaryUrl };
    } else if (await adapter.detect(url)) {
      return { adapter };
    }
  }

  return titleHint ? fromHint(titleHint) : undefined;
}
