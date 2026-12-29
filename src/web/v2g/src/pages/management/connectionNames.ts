import { readAccounts } from '../../../../api';
import type { ApiRequestOptions } from '../../../../api';
import { resolveConnectionLabel } from '../../../../domain/connectionLabel';
import { type ManagementAccount } from './resourceQueries';

type NamedConnection = Pick<ManagementAccount, 'id' | 'displayName' | 'username'>;
/** 传入编号和其他接口带来的用户名，返回给人看的名称。 */
export type ConnectionNamer = (id: number, username?: string | null) => string;

/** 名称只用来说明是哪个连接，读不到时不影响其他内容。 */
export async function readConnections(options: ApiRequestOptions): Promise<readonly NamedConnection[]> {
  try {
    return (await readAccounts(false, options)).accounts;
  } catch (error) {
    if (options.signal?.aborted) throw error;
    return [];
  }
}

/** 连接在各处写同一个名称。没有读到时写用户名，再没有就写编号。 */
export function connectionNamer(
  connections: readonly NamedConnection[],
  t: (text: string) => string = (text) => text,
): ConnectionNamer {
  const names = new Map(
    connections.map((connection) => {
      const { label, translate } = resolveConnectionLabel(connection);
      return [connection.id, translate ? t(label) : label];
    }),
  );
  return (id, username) => names.get(id) ?? (username || t(`连接 #${id}`));
}

/** 后台任务里没做成的连接，写明是哪个、为什么。 */
export function failedConnections(
  rows: readonly Record<string, unknown>[],
  nameOf: ConnectionNamer,
  /** 服务器没有给出原因时写的话。 */
  fallback: string,
): { name: string; message: string }[] {
  return rows
    .filter(({ status }) => status === 'failed')
    .map(({ accountId, errorMessage, message }) => {
      const reason = errorMessage || message;
      return { name: nameOf(Number(accountId)), message: typeof reason === 'string' && reason ? reason : fallback };
    });
}
