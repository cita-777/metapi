import { errorMessage, parseStatusFromFailureMessage } from '../shared/errors.js';
import { asTrimmedString } from '../shared/values.js';
import {
  checkinVerificationKind,
  isAlreadyCheckedInMessage,
  isCloudflareChallenge,
  isCloudflareTunnelError,
  isTokenExpiredError,
  isUnsupportedCheckinMessage,
  NEW_API_INVALID_PROFILE,
} from './alertRules.js';

type FailureReasonCategory =
  | 'verification'
  | 'auth'
  | 'network'
  | 'site'
  | 'state'
  | 'unknown';

type FailureReasonCode =
  | 'site_disabled'
  | 'checkin_not_supported'
  | 'manual_turnstile_required'
  | 'manual_pow_required'
  | 'cloudflare_tunnel_unavailable'
  | 'cloudflare_challenge'
  | 'token_expired'
  | 'already_checked_in'
  | 'network_timeout'
  | 'upstream_error'
  | 'unknown_error';

type FailureReason = {
  code: FailureReasonCode;
  category: FailureReasonCategory;
  title: string;
  actionHint: string;
  detailHint: string;
};

function includesAny(text: string, keywords: string[]): boolean {
  return keywords.some((keyword) => text.includes(keyword));
}

export function classifyFailureReason(
  input: { message?: string | null; status?: string | null; httpStatus?: number | null },
): FailureReason {
  const rawMessage = input.message?.trim() ?? '';
  const text = rawMessage.toLowerCase();
  const status = (input.status || '').toLowerCase();
  const httpStatus = typeof input.httpStatus === 'number' ? input.httpStatus : 0;

  if (status === 'skipped' && includesAny(text, ['site disabled', '站点已禁用'])) {
    return {
      code: 'site_disabled',
      category: 'site',
      title: '站点已禁用',
      actionHint: '启用站点后再试',
      detailHint: '该账号所属站点处于禁用状态，任务会自动跳过。',
    };
  }

  const alreadyCheckedIn = status === 'success'
    ? isAlreadyCheckedInMessage(rawMessage)
    : includesAny(text, ['already checked in', 'already signed', '今天已经签到', '今日已签到', '已经签到']);
  // 成功的消息里也可能出现“超时未领取”之类的字样，不能按失败归类。
  if (status === 'success' && !alreadyCheckedIn) {
    return {
      code: 'unknown_error',
      category: 'unknown',
      title: '执行成功',
      actionHint: '无需操作',
      detailHint: '任务已成功完成。',
    };
  }

  const tokenExpired = isTokenExpiredError({ status: httpStatus > 0 ? httpStatus : undefined, message: rawMessage });
  const tunnelError = isCloudflareTunnelError(rawMessage);
  if (!tokenExpired && !tunnelError && !isCloudflareChallenge(rawMessage) && isUnsupportedCheckinMessage(text)) {
    return {
      code: 'checkin_not_supported',
      category: 'site',
      title: '站点未开启签到',
      actionHint: '无需重试（非故障）',
      detailHint: '站点未开启签到或未提供签到接口，已自动跳过。',
    };
  }

  const verification = checkinVerificationKind(rawMessage);
  if (verification) {
    return {
      code: verification === 'PoW' ? 'manual_pow_required' : 'manual_turnstile_required',
      category: 'verification',
      title: '需要人工验证',
      actionHint: '浏览器先人工签到一次',
      detailHint: verification === 'PoW'
        ? '站点要求完成 PoW 工作量证明，请在浏览器中人工签到。'
        : '站点开启了 Turnstile 人机验证，自动签到无法直接通过。',
    };
  }

  if (tunnelError) {
    return {
      code: 'cloudflare_tunnel_unavailable',
      category: 'network',
      title: '站点隧道不可用',
      actionHint: '稍后重试或联系站点方',
      detailHint: 'Cloudflare Tunnel 当前不可达，通常是站点侧网络或隧道进程问题。',
    };
  }

  if (isCloudflareChallenge(rawMessage)) {
    return {
      code: 'cloudflare_challenge',
      category: 'verification',
      title: '触发 Cloudflare 验证',
      actionHint: '降低频率并稍后重试',
      detailHint: '请求触发了防护挑战，建议稍后再试或更换稳定站点。',
    };
  }

  if (tokenExpired) {
    return {
      code: 'token_expired',
      category: 'auth',
      title: '令牌失效',
      actionHint: '重新登录或同步新令牌',
      detailHint: '账号访问令牌可能过期或无效，需更新认证信息。',
    };
  }

  if (alreadyCheckedIn) {
    return {
      code: 'already_checked_in',
      category: 'state',
      title: '今日已签到',
      actionHint: '无需重复执行',
      detailHint: '该账号当天签到已完成，重复请求会被站点拒绝或跳过。',
    };
  }

  if (includesAny(text, ['timeout', 'timed out', 'etimedout', '请求超时', '超时'])) {
    return {
      code: 'network_timeout',
      category: 'network',
      title: '请求超时',
      actionHint: '稍后重试并检查网络',
      detailHint: '请求在超时时间内未完成，可能是网络波动或站点响应慢。',
    };
  }

  if (httpStatus >= 500 || includesAny(text, ['http 5', 'upstream', 'internal server error'])) {
    return {
      code: 'upstream_error',
      category: 'site',
      title: '上游站点错误',
      actionHint: '稍后重试',
      detailHint: '站点返回服务端错误，通常需要站点恢复后才可成功。',
    };
  }

  return {
    code: 'unknown_error',
    category: 'unknown',
    title: '未知错误',
    actionHint: '查看详细日志后重试',
    detailHint: '暂未识别到明确错误类型，可根据原始信息进一步排查。',
  };
}

export const balanceSkipMessages = {
  site_disabled: '站点已禁用未刷新余额',
  identity_changed: '连接或站点设置已变更，请重新刷新',
  proxy_only: '当前连接不支持查询余额',
} as const;

export type BalanceSkipReason = keyof typeof balanceSkipMessages;

// 会话站点的错误可能附带凭据、响应正文或数据库参数。任务、健康记录和通知共用受控原因。
export function balanceFailureMessage(error: unknown) {
  const raw = typeof error === 'string' ? error : errorMessage(error, '');
  if (raw === NEW_API_INVALID_PROFILE) return NEW_API_INVALID_PROFILE;
  const message = asTrimmedString(raw);
  const status = parseStatusFromFailureMessage(message);
  if (status === 401 || status === 403) return `余额刷新失败（HTTP ${status}），请检查余额查询权限`;
  if (status === 429 || message === 'OpenRouter 请求过于频繁，请稍后再试') return '余额刷新失败（HTTP 429），请稍后再试';
  if (status) return `余额刷新失败（HTTP ${status}）`;
  const code = /^余额查询失败（业务码 (-?\d{1,10})）$/.exec(message)?.[1];
  if (code) return `余额刷新失败（业务码 ${code}）`;
  if (/余额字段|币种|有效余额|有效的 JSON|超出有效范围/.test(message)) return '余额刷新失败，返回的余额数据无效';
  const reason = classifyFailureReason({ message });
  if (reason.category === 'auth' || /无权查看账户余额|缺少余额查询凭据/.test(message)) return '余额刷新失败，请检查余额查询权限';
  if (reason.code === 'network_timeout') return '余额刷新失败（请求超时）';
  if (reason.category === 'network' || /无法连接|fetch failed|network error/i.test(message)) return '余额刷新失败，请检查网络和代理设置';
  return '余额刷新失败（未知错误）';
}

export function initialBalanceWarning(error: unknown) {
  return `连接已保存，${balanceFailureMessage(error)}`;
}
