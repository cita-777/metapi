type ConnectionIdentity = { id: number; displayName: string; username?: string | null };

// 仅恰好等于当前 ID 的回退名视为系统文案；相似名称与用户文本不猜测翻译。
export function resolveConnectionLabel(account: ConnectionIdentity): { label: string; translate: boolean } {
  const label = account.displayName || account.username || `#${account.id}`;
  return { label, translate: label === `连接 #${account.id}` };
}

/** 写在连接名旁边的站点名。连接默认以站点命名，例如“示例中转站 #2”，这时不再写一遍。 */
export function siteBeside(label: string, siteName: string | null | undefined): string {
  if (!siteName || label === siteName || label.startsWith(`${siteName} `)) return '';
  return siteName;
}

// 先用管理接口的权威名称。仅在完整连接列表确认缺失后标记历史账号；
// 历史日志里的 username 是当时快照，保留原文，不交给 UI 翻译器。
export function resolveLogConnectionLabel(
  log: { accountId: number | null; username: string | null },
  accounts: readonly ConnectionIdentity[] | undefined,
): { label: string; translate: boolean } {
  const account = accounts?.find((item) => item.id === log.accountId);
  if (account) return resolveConnectionLabel(account);
  if (log.username) return { label: log.username, translate: false };
  if (log.accountId == null) return { label: '未关联', translate: true };
  return { label: accounts ? `历史账号 #${log.accountId}` : `连接 #${log.accountId}`, translate: true };
}
