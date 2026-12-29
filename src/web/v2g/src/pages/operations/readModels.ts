import type { ApiRequestOptions } from '../../../../api';
import { recordsOf } from '../../../../valueHelpers';
import { connectionNamer, failedConnections, readConnections } from '../management/connectionNames';
import type { WaitForTask } from '../../../../domain/commandResult';

/** 等所有连接读完模型，没有读到的逐个写明是哪个、为什么。 */
export async function readModels(
  jobId: unknown,
  options: ApiRequestOptions,
  say: (progress: string) => void,
  wait: WaitForTask,
): Promise<{ message?: string; failedItems?: { name: string; message: string }[] }> {
  say('正在读取所有连接的模型…');
  const { refresh } = await wait(jobId);
  const rows = recordsOf(refresh);
  if (!rows.some(({ status }) => status === 'failed')) return {};
  const failedItems = failedConnections(rows, connectionNamer(await readConnections(options)), '站点没有返回模型');
  return { message: `${failedItems.length} 个连接没有读到模型`, failedItems };
}
