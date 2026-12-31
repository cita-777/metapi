import type { AdminAccount } from '../../../../../shared/adminAccountSchemas.js';
import { usesManagementKey } from '../../../../domain/modelKey';
import type { LampState } from '@/components/shared/Lamps';
import type { ManagementAccount } from './resourceQueries';

export type AccountStatus = AdminAccount['status'];

/** 模型目录和路由通道可能没有返回账号状态，缺失或未知时沿用停用的处理。 */
export function normalizeAccountStatus(status: string | null | undefined): AccountStatus {
  return status === 'active' || status === 'expired' ? status : 'disabled';
}

type Health = Pick<ManagementAccount, 'status' | 'site' | 'runtimeHealth' | 'hasModelKey'>;

/** 需要处理的问题。连接正常或已手动停用时为空。 */
export function connectionProblem(account: Health): string {
  if (account.status === 'expired') return '凭据已失效';
  if (account.status !== 'active') return '';
  if (account.site.status === 'disabled') return '所属站点已停用';
  if (account.hasModelKey === false) return '还没有可用于转发的模型 Key';
  return ['unhealthy', 'degraded'].includes(account.runtimeHealth.state)
    ? account.runtimeHealth.reason || '状态异常'
    : '';
}

/** 列表里放不下完整原因：去掉状态码前缀，直接显示是什么问题。完整内容放在 title。 */
export function shortReason(problem: string): string {
  return problem.replace(/^上游返回 HTTP \d+[：:]\s*/, '');
}

/** 状态的文字，正常时也有，用于读屏和悬停。 */
export function connectionStatus(account: Health): string {
  return connectionProblem(account) || (account.status === 'active' ? '可用' : '已停用');
}

/** 名称和站点重复时只写区别：DeepSeek 站点里的“DeepSeek #2”写成“API Key #2”。 */
export function connectionLabel(
  account: Credential & Pick<ManagementAccount, 'displayName'>,
  siteName: string,
): string {
  if (!account.displayName.startsWith(siteName)) return account.displayName;
  const rest = account.displayName.slice(siteName.length);
  if (!/^(\s*#\d+)?$/.test(rest)) return account.displayName;
  return `${connectionKind(account)}${rest}`;
}

type Credential = Pick<ManagementAccount, 'credentialMode' | 'oauthProvider'> & Partial<Pick<ManagementAccount, 'site'>>;

/** 用什么方式连接站点。 */
export function connectionKind(account: Credential): '订阅账号' | 'API Key' | '账号' | '管理 Key' {
  if (account.oauthProvider) return '订阅账号';
  return account.credentialMode === 'apikey' ? 'API Key' : usesManagementKey(account.site?.platform) ? '管理 Key' : '账号';
}

export function connectionLamp(account: Health): LampState {
  if (account.status === 'expired') return 'error';
  if (account.status !== 'active' || account.site.status === 'disabled') return 'off';
  if (account.hasModelKey === false) return 'warn';
  if (account.runtimeHealth.state === 'unhealthy') return 'error';
  return account.runtimeHealth.state === 'degraded' ? 'warn' : 'on';
}

/** 筛选用的状态，每个连接只属于其中一种。 */
export function connectionState(account: Health): '可用' | '异常' | '凭据失效' | '已停用' {
  if (account.status === 'expired') return '凭据失效';
  const lamp = connectionLamp(account);
  if (lamp === 'off') return '已停用';
  return lamp === 'on' ? '可用' : '异常';
}

/** 现在能不能用。变慢的连接仍然能用。 */
export function isUsable(account: Health): boolean {
  const lamp = connectionLamp(account);
  return account.hasModelKey !== false && (lamp === 'on' || lamp === 'warn');
}

/** 凭据已失效或被上游拒绝，直接更新凭据比重新读取模型有效。 */
export function needsCredentialRepair(account: Health): boolean {
  if (account.status === 'expired') return true;
  return (
    account.status === 'active' &&
    account.hasModelKey !== false &&
    account.runtimeHealth.state === 'unhealthy' &&
    /API Key\s*已?无效|凭据已失效/i.test(account.runtimeHealth.reason)
  );
}
