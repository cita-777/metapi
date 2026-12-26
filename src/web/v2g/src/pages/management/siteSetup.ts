import { ApiError } from '../../../../api';
import { isRecord } from '../../../../valueHelpers';
import { detectPlatformByUrlHint } from '../../../../../shared/platformIdentity.js';
import type { ManagementSite } from './resourceQueries';

const PLATFORM_LABELS: Record<string, string> = {
  'new-api': 'New API',
  'one-api': 'One API',
  'one-hub': 'OneHub',
  'done-hub': 'DoneHub',
  veloera: 'Veloera',
  anyrouter: 'AnyRouter',
  sub2api: 'Sub2API',
  openai: 'OpenAI 兼容接口',
  claude: 'Claude 兼容接口',
  gemini: 'Gemini 兼容接口',
  codex: 'Codex',
  cliproxyapi: 'CLIProxyAPI',
  orcarouter: 'OrcaRouter',
  cheaperinference: 'Cheaper Inference',
  nodecode: 'Nodecode',
  martllm: 'MartLLM',
};

/** 可以手动选择的平台。只能通过 OAuth 使用的内置平台不在这里。 */
export const SITE_PLATFORMS = Object.keys(PLATFORM_LABELS);

const OAUTH_PLATFORM_LABELS: Record<string, string> = {
  'gemini-cli': 'Gemini CLI',
  antigravity: 'Antigravity',
};

/** 没有收录的平台原样显示。 */
export function platformLabel(platform: string): string {
  const labels = { ...PLATFORM_LABELS, ...OAUTH_PLATFORM_LABELS };
  return Object.hasOwn(labels, platform) ? labels[platform] : platform;
}

/** 内置的 Codex、Gemini CLI 和 Antigravity 官方站点只能通过 OAuth 授权添加连接。 */
export function requiresOAuth(site: Pick<ManagementSite, 'platform' | 'url'>): boolean {
  return site.platform === 'gemini-cli' || site.platform === 'antigravity'
    || (site.platform === 'codex' && detectPlatformByUrlHint(site.url) === 'codex');
}

/** 添加连接的地址。订阅类站点去授权；不传站点时在表单里再选。 */
export function addConnectionPath(site?: Pick<ManagementSite, 'id' | 'platform' | 'url'>): string {
  if (site && requiresOAuth(site)) return `/oauth?create=1&provider=${encodeURIComponent(site.platform)}`;
  return `/sites?connect=${site?.id ?? 'any'}`;
}

export const editConnectionPath = (id: number | string) => `/sites?connection=${id}`;

/** 官方服务的图标。中转站没有统一的图标，不按名称猜。 */
const OFFICIAL_BRANDS: Record<string, string> = {
  'api.openai.com': 'gpt',
  'chatgpt.com': 'gpt',
  'api.anthropic.com': 'claude',
  'generativelanguage.googleapis.com': 'gemini',
  'cloudcode-pa.googleapis.com': 'gemini',
  'api.deepseek.com': 'deepseek',
  'api.x.ai': 'grok',
  'api.moonshot.cn': 'moonshot',
  'open.bigmodel.cn': 'glm',
  'api.minimaxi.com': 'minimax',
  'coding.dashscope.aliyuncs.com': 'qwen',
  'dashscope.aliyuncs.com': 'qwen',
  'ark.cn-beijing.volces.com': 'doubao',
};

export function officialBrand(url: string): string | undefined {
  try {
    return OFFICIAL_BRANDS[new URL(url).hostname];
  } catch {
    return undefined;
  }
}

/** 没写协议时补上。本机、内网 IP 和不带点号的主机名（如 Docker 服务名）通常没有证书，用 http。 */
export function completeSiteUrl(text: string): string {
  const url = text.trim();
  if (!url || /^[a-z][a-z\d+.-]*:\/\//i.test(url)) return url;
  return `${/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|[\w-]+(:\d+)?(\/|$))/i.test(url) ? 'http' : 'https'}://${url}`;
}

/** 站点名称留空时使用的默认名称。 */
export function siteNameFromUrl(text: string): string {
  try {
    return new URL(completeSiteUrl(text)).hostname.replace(/^www\./, '');
  } catch {
    return '';
  }
}

/** 本地检查地址格式：必须是 http(s)，主机名是 IPv6、带点号的域名/IP，或 localhost、Docker 服务名这样的单段名称。 */
export function isValidSiteUrl(text: string): boolean {
  try {
    const parsed = new URL(completeSiteUrl(text));
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase();
    if (!host) return false;
    if (host.startsWith('[') && host.endsWith(']')) return true;
    // 直接输入的中文会被转成 xn-- 开头的主机名，不算地址。
    if (!host.includes('.')) return /^\w([\w-]*\w)?$/.test(host) && !host.startsWith('xn--');
    return !/^\.|\.$|\.\./.test(host);
  } catch {
    return false;
  }
}

const SITE_ERRORS: Record<string, string> = {
  undetected: '没有识别出平台类型，请检查地址能否访问，或者手动选择平台类型',
  duplicate: '这个地址和平台的站点已经存在，可以直接为它添加连接',
  conflict: '站点刚刚被其他操作修改过，请关闭后重新打开再编辑',
};

function siteErrorReason(error: unknown): unknown {
  return error instanceof ApiError && isRecord(error.payload) ? error.payload.reason : undefined;
}

export function isUndetectedPlatform(error: unknown): boolean {
  return siteErrorReason(error) === 'undetected';
}

export function isDuplicateSite(error: unknown): boolean {
  return siteErrorReason(error) === 'duplicate';
}

export function duplicateSiteId(error: unknown): number | undefined {
  if (!(error instanceof ApiError) || !isRecord(error.payload)) return undefined;
  const id = error.payload.existingSiteId;
  return typeof id === 'number' && Number.isSafeInteger(id) && id > 0 ? id : undefined;
}

/** 服务器的站点错误是英文，按错误原因换成中文说明；其他错误原样抛出。 */
export function explainSiteError(error: unknown): never {
  const reason = siteErrorReason(error);
  if (typeof reason === 'string' && Object.hasOwn(SITE_ERRORS, reason)) throw new Error(SITE_ERRORS[reason]);
  throw error;
}
