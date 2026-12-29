import type { OAuthSessionSnapshot } from './oauthSession.js';

type Recovery = NonNullable<Extract<OAuthSessionSnapshot, { status: 'error' }>['recovery']>;

// 管理端可能一直显示旧结果。连接编号只能帮助定位，保存时要用重新核对过的身份代次。
export const disabledConnectionHint = '请先刷新「OAuth 管理」的连接列表，核对当前账号和工作区。若身份匹配且连接仍停用，可按需在编辑页启用并保存。未读到模型时，在「模型」中点「重新读取」。已有连接无需重复添加';
export const oauthSessionNotFoundMessage = `OAuth 会话不存在或已过期，服务重启后也无法继续原会话。${disabledConnectionHint}`;

export function oauthRecoveryMessage({ created, accountId, sessionInvalid }: Recovery) {
  const message = created
    ? `OAuth 授权未完成，连接 #${accountId} 已保留换新后的凭据并停用。${disabledConnectionHint}`
    : `OAuth 授权未完成，连接 #${accountId} 已保留换新后的凭据，原有设置和模型已恢复。请刷新「OAuth 管理」的连接列表，核对当前账号、工作区和启停状态`;
  return sessionInvalid ? `OAuth 会话已失效。${message}` : message;
}
