import { ApiError } from '../../../../api';
import { isRecord } from '../../../../valueHelpers';
import { ordinarySiteName, requiresOAuth, siteProvider, type SiteTarget } from '../../../../domain/siteConnection';
import type { ManagementAccount, ManagementSite } from './resourceQueries';

export { requiresOAuth } from '../../../../domain/siteConnection';

const PLATFORM_LABELS: Record<string, string> = {
  'new-api': 'New API',
  sub2api: 'Sub2API',
  openai: 'OpenAI 兼容接口',
  claude: 'Claude 兼容接口',
  gemini: 'Gemini 兼容接口',
  codex: 'Codex',
  cliproxyapi: 'CLIProxyAPI',
  openrouter: 'OpenRouter',
  orcarouter: 'OrcaRouter',
  cheaperinference: 'Cheaper Inference',
  nodecode: 'Nodecode',
};

/** 可以手动选择的平台。只能通过 OAuth 使用的内置平台不在这里。 */
export const SITE_PLATFORMS = Object.keys(PLATFORM_LABELS);

const OAUTH_PLATFORM_LABELS: Record<string, string> = {
  antigravity: 'Antigravity',
};

/** 没有收录的平台原样显示。 */
export function platformLabel(platform: string): string {
  const labels = { ...PLATFORM_LABELS, ...OAUTH_PLATFORM_LABELS };
  return Object.hasOwn(labels, platform) ? labels[platform] : platform;
}

/** 只在普通视图做投影。原始资源仍供授权页、路由、日志与站点查重使用。 */
export function ordinarySites(sites: readonly ManagementSite[], accounts: readonly ManagementAccount[]) {
  const ordinary: ManagementAccount[] = [];
  const sharedSiteIds = new Set<number>();
  const accountsOf = new Map<number, ManagementAccount[]>();
  for (const account of accounts) {
    if (account.oauthProvider) {
      sharedSiteIds.add(account.siteId);
      continue;
    }
    const group = accountsOf.get(account.siteId) ?? [];
    group.push(account);
    accountsOf.set(account.siteId, group);
  }
  const visible: ManagementSite[] = [];
  for (const site of sites) {
    const linked = accountsOf.get(site.id) ?? [];
    if (site.oauthAccountCount) sharedSiteIds.add(site.id);
    const shared = sharedSiteIds.has(site.id);
    const name = ordinarySiteName(site);
    // 仅凭有无连接不能区分自动创建的宿主和用户创建的空站点。
    if (!linked.length && (requiresOAuth(site) || shared || site.oauthProvider || name !== site.name)) continue;
    ordinary.push(...linked);
    visible.push({
      ...site,
      name,
      accountCount: linked.length,
      totalBalance: shared ? linked.reduce((sum, account) => sum + (account.balance ?? 0), 0) : site.totalBalance,
    });
  }
  return { sites: visible, accounts: ordinary, accountsOf, sharedSiteIds };
}

/** 从旧地址进入仅能授权的宿主时，跳转到独立的授权页。 */
export function addConnectionPath(site?: SiteTarget & { id: number }): string {
  if (site && requiresOAuth(site)) {
    const provider = siteProvider(site);
    return provider ? `/oauth?create=1&provider=${encodeURIComponent(provider)}` : '/oauth';
  }
  return `/sites?connect=${site?.id ?? 'any'}`;
}

export const createModelKeyPath = (id: number) => `/tokens?accountId=${id}&create=1`;

export const editConnectionPath = (id: number | string) => `/sites?connection=${id}`;

/** 旧链接可能引用了不在普通站点页展示的订阅账号，须先用完整资源定位。 */
export function subscriptionTarget(
  params: URLSearchParams,
  sites: readonly ManagementSite[],
  accounts: readonly ManagementAccount[],
): string | null {
  const accountId = params.get('connection') ?? params.get('models');
  if (accountId) {
    const account = accounts.find(({ id }) => String(id) === accountId);
    return account?.oauthProvider ? `/oauth?${params.has('models') ? 'models' : 'edit'}=${account.id}` : null;
  }
  const connect = params.get('connect');
  const siteId = connect ?? params.get('edit') ?? params.get('focusSiteId') ?? params.get('siteId');
  if (!siteId) return null;
  const site = sites.find((item) => String(item.id) === siteId);
  if (!site) return null;
  if (connect) return requiresOAuth(site) ? addConnectionPath(site) : null;
  const linked = accounts.filter((account) => account.siteId === site.id);
  if (linked.some((account) => !account.oauthProvider)) return null;
  if (linked.length) return `/oauth?siteId=${site.id}`;
  if (requiresOAuth(site)) return addConnectionPath(site);
  return site.oauthProvider || ordinarySiteName(site) !== site.name ? addConnectionPath(site) : null;
}

/** 官方服务的图标。中转站没有统一的图标，不按名称猜。 */
const OFFICIAL_BRANDS: Record<string, string> = {
  'openrouter.ai': 'openrouter',
  'api.openai.com': 'gpt',
  'chatgpt.com': 'gpt',
  'api.anthropic.com': 'claude',
  'generativelanguage.googleapis.com': 'gemini',
  'cloudcode-pa.googleapis.com': 'gemini',
  'api.deepseek.com': 'deepseek',
  'api.x.ai': 'grok',
  'api.moonshot.cn': 'moonshot',
  'api.moonshot.ai': 'moonshot',
  'open.bigmodel.cn': 'glm',
  'api.minimax.cn': 'minimax',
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

/** 共享站点冲突应保留服务端给出的具体原因，旧响应按错误类型说明。 */
export function explainSiteError(error: unknown): never {
  const reason = siteErrorReason(error);
  if (reason === 'conflict' && error instanceof ApiError && isRecord(error.payload)
    && typeof error.payload.error === 'string' && error.payload.error.trim()) {
    throw new Error(error.payload.error);
  }
  if (typeof reason === 'string' && Object.hasOwn(SITE_ERRORS, reason)) throw new Error(SITE_ERRORS[reason]);
  throw error;
}
