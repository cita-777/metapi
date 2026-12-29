import type { ApiRequestOptions } from '../../../../api';
import { tokenSyncResult } from '../../../../../shared/keyAdminContracts';
import { failedConnections, type ConnectionNamer } from '../management/connectionNames';
import { api, type Say } from '../management/resourceQueries';
import type { WaitForTask } from '../../../../domain/commandResult';

/** 新增和更新了几个，有没有跳过的连接。 */
function doneText({ created, updated, deferred }: Record<string, unknown>, skipped = 0): string {
  const parts = [
    { count: created, text: (count: number) => `新增 ${count} 个` },
    { count: updated, text: (count: number) => `更新 ${count} 个` },
    { count: skipped, text: (count: number) => `跳过 ${count} 个连接` },
    { count: deferred, text: (count: number) => `暂缓导入 ${count} 个` },
  ].flatMap(({ count, text }) => (typeof count === 'number' && count > 0 ? [text(count)] : []));
  if (typeof deferred === 'number' && deferred > 0) parts.push('请先核对并补全令牌');
  return ['令牌同步已完成', ...parts].join('，');
}

/** 从站点同步令牌，不传 accountId 时同步所有连接。没同步成的逐个写明是哪个连接、为什么。 */
export async function syncTokens(
  accountId: number | undefined,
  identityRevision: number | undefined,
  nameOf: ConnectionNamer,
  options: ApiRequestOptions,
  say: Say,
  wait: WaitForTask,
): Promise<Record<string, unknown>> {
  const reasons: Record<string, string> = {
    account_inactive: '连接已停用', site_disabled: '站点已禁用', conflict: '连接身份或令牌已变更，请重新读取',
    busy: '这个账号正在新建或同步令牌，请稍后再试', upstream_failed: '请求上游失败',
    missing_access_token: '连接没有会话凭据，读不到令牌', no_upstream_tokens: '没有同步到令牌',
    apikey_connection: 'API Key 连接不支持账号令牌', unconfirmed: '未能确认操作结果，请先核对，勿重复提交',
  };
  const sync = async () => {
    if (accountId) {
      if (!identityRevision) throw new Error('连接身份或令牌已变更，请重新读取');
      say('正在同步令牌…');
      const { result, coverage } = await api.accountTokens.sync({ accountId, expectedIdentityRevision: identityRevision }, options);
      if (result.status === 'skipped' && result.reason !== 'metadata_only') throw new Error(reasons[result.reason] ?? '没有同步到令牌');
      return { results: [result], coverage };
    }
    say('正在同步所有连接的令牌…');
    const { taskId } = await api.accountTokens.syncAll(options);
    const parsed = tokenSyncResult.safeParse(await wait(taskId));
    if (!parsed.success) throw new Error('未能确认操作结果，请先核对，勿重复提交');
    return parsed.data;
  };
  const { results, coverage } = await sync();
  const summary = { created: 0, updated: 0, deferred: 0 };
  let skipped = 0;
  for (const row of results) {
    if (row.status === 'synced') {
      summary.created += row.created;
      summary.updated += row.updated;
      summary.deferred += row.deferred ?? 0;
    } else if (row.status === 'skipped' && row.reason !== 'apikey_connection') skipped++;
  }
  const failedItems = results.flatMap(row => row.status === 'failed' || row.status === 'cancelled'
    ? [{ name: nameOf(row.accountId), message: row.status === 'cancelled' ? '已取消，尚未提交' : reasons[row.reason] ?? '没有同步到令牌' }] : []);
  failedItems.push(...failedConnections(coverage?.refresh ?? [], nameOf, '站点没有返回模型'));
  if (coverage?.rebuild === 'failed') failedItems.push({ name: '路由', message: '资源已保存，路由重建失败' });
  return {
    message: accountId && skipped ? 'OpenRouter 不返回已有 Key 的完整内容，已跳过同步，保留本地令牌' : doneText(summary, skipped),
    failedItems,
  };
}
