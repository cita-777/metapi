import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Monogram } from '@/components/shared/Monogram';
import { Editor } from '@/components/shared/ManagementUi';
import { siteBeside } from '../../../../domain/connectionLabel';
import type { ConnectionNamer } from '../management/connectionNames';
import type { MissingToken } from './useRouteHints';

/** 缺少令牌的连接。补上令牌后，对应的通道会自动出现。 */
export function MissingTokens({
  items,
  nameOf,
  onClose,
}: {
  items: MissingToken[];
  nameOf: ConnectionNamer;
  onClose: () => void;
}) {
  return (
    <Editor title="缺少令牌的连接" onClose={onClose}>
      <ul className="-mx-3 min-w-0">
        {items.map((item) => {
          const name = nameOf(item.accountId, item.username);
          const site = siteBeside(name, item.siteName);
          return (
            <li key={item.accountId} className="cb-line flex min-h-16 items-center gap-3.5 px-3 py-2.5">
              <Monogram name={item.siteName} state="warn" size={28} />
              <div className="min-w-0 flex-1">
                <p className="flex min-w-0 gap-2 text-sm leading-snug">
                  <span translate="no" className="truncate font-semibold">{name}</span>
                  {site && <span translate="no" className="cb-faint truncate">{site}</span>}
                </p>
                <p title={item.models.join('、')} className="cb-faint truncate text-xs leading-relaxed">
                  {item.groups.length > 0 && `缺少分组 ${item.groups.join('、')}，`}
                  {`${item.models.length} 个模型：`}<span translate="no">{item.models.slice(0, 5).join('、')}</span>
                </p>
              </div>
              <Button asChild size="xs" variant="secondary" className="shrink-0">
                <Link to={`/tokens?accountId=${item.accountId}&create=1`}>添加令牌</Link>
              </Button>
            </li>
          );
        })}
      </ul>
    </Editor>
  );
}
