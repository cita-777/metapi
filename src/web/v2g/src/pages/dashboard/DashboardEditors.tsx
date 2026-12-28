import { lazy, useState } from 'react';
import { Drawers } from '@/components/shared/Drawers';
import type { KeyUsageTarget } from '../management/KeyUsage';
import { readKeyValue, type ManagementAccount, type ManagementDownstreamKey, type ManagementSite } from '../management/resourceQueries';
import { useEditorParams } from '../management/useEditorParams';
import type { Attention } from './attention';
import type { AttentionQueue } from './useAttention';

const ConnectionEditor = lazy(() => import('../management/ConnectionEditor').then((module) => ({ default: module.ConnectionEditor })));
const KeyEditor = lazy(() => import('../management/KeyEditor').then((module) => ({ default: module.KeyEditor })));
const KeyUsage = lazy(() => import('../management/KeyUsage').then((module) => ({ default: module.KeyUsage })));

/** 在仪表盘上直接打开连接和密钥，用的是它们自己页面上的编辑面板。同时只开一个。 */
export function useDashboardEditors({ accounts, keys, sites, queue }: {
  accounts: readonly ManagementAccount[] | undefined;
  keys: readonly ManagementDownstreamKey[] | null | undefined;
  sites: readonly ManagementSite[] | undefined;
  queue: AttentionQueue;
}) {
  const connection = useEditorParams(accounts, ['connection', 'models'], 'connect', ['key']);
  const downstreamKey = useEditorParams(keys ?? undefined, ['key'], 'connect', ['connection', 'models']);
  const [usage, setUsage] = useState<KeyUsageTarget | null>(null);
  const account = connection.target;
  const key = downstreamKey.target;
  const live = account && (accounts?.find(({ id }) => id === account.id) ?? account);
  const inQueue = (id: string) => queue.items.find((item) => item.id === id);
  const checking = account ? inQueue(`connection:${account.id}`) : undefined;
  return {
    openId: account ? `connection:${account.id}` : key ? `key:${key.id}` : undefined,
    open: (item: Attention) => {
      if (item.kind === 'connection') connection.open(item.account);
      if (item.kind === 'key') downstreamKey.open(item.key);
    },
    panels: (
      <Drawers>
        {account && live && (
          <ConnectionEditor
            key={`connection:${account.id}`}
            oauth={Boolean(account.oauthProvider)}
            value={account}
            live={live}
            onCheck={() => queue.check(live)}
            checking={checking !== undefined && queue.busy(checking)}
            models={{
              open: connection.params.has('models'),
              onOpen: (open) => connection.open(account, open ? 'models' : undefined),
              sharedSite: !account.oauthProvider && accounts?.some(({ siteId, oauthProvider }) => siteId === account.siteId && oauthProvider),
            }}
            availableSites={sites}
            onClose={connection.close}
          />
        )}
        {key && (
          <KeyEditor
            key={`key:${key.id}`}
            value={key}
            live={keys?.find(({ id }) => id === key.id) ?? key}
            readKey={() => readKeyValue(key.id)}
            onUsage={(apiKey) => setUsage({ name: key.name, title: '调用方法', apiKey, saved: key })}
            groups={[...new Set(keys?.map(({ groupName }) => groupName ?? ''))].filter(Boolean).sort()}
            tags={[...new Set(keys?.flatMap((item) => item.tags))].sort()}
            onClose={downstreamKey.close}
            onKeySaved={setUsage}
          />
        )}
        {usage && <KeyUsage {...usage} onClose={() => setUsage(null)} />}
      </Drawers>
    ),
  };
}
