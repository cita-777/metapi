import type { ApiRequestOptions } from '../../../../api';
import { isRecord, recordsOf } from '../../../../valueHelpers';
import { failedConnections, type ConnectionNamer } from '../management/connectionNames';
import { api, commandResult, type Say } from '../management/resourceQueries';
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
  nameOf: ConnectionNamer,
  options: ApiRequestOptions,
  say: Say,
  wait: WaitForTask,
): Promise<Record<string, unknown>> {
  if (accountId) {
    say('正在同步令牌…');
    const result = commandResult(await api.syncAccountTokens(accountId, options));
    if (result.reason === 'metadata_only') {
      return { ...result, message: 'OpenRouter 不返回已有 Key 的完整内容，已跳过同步，保留本地令牌' };
    }
    if (result.status === 'skipped')
      throw new Error(typeof result.message === 'string' ? result.message : '连接没有会话凭据，读不到令牌');
    return { ...result, message: doneText(result) };
  }
  say('正在同步所有连接的令牌…');
  const { jobId } = commandResult(await api.syncAllAccountTokens(false, options));
  const { summary, results, coverageRefresh } = await wait(jobId);
  const synced = recordsOf(results);
  // API Key 连接本来就没有令牌，不算跳过。
  const skipped = synced.filter(({ status, reason }) => status === 'skipped' && reason !== 'apikey_connection');
  const refreshed = isRecord(coverageRefresh) ? recordsOf(coverageRefresh.refresh) : [];
  return {
    success: true,
    message: doneText(isRecord(summary) ? summary : {}, skipped.length),
    failedItems: [
      ...failedConnections(synced, nameOf, '没有同步到令牌'),
      ...failedConnections(refreshed, nameOf, '站点没有返回模型'),
    ],
  };
}
