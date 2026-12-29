import { useState } from 'react';
import { Ban, Download, Ellipsis, KeyRound, Percent, RefreshCw } from 'lucide-react';
import { toast } from '@/components/ui/toast';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';
import { isRecord } from '../../../../valueHelpers';
import { Drawers } from '@/components/shared/Drawers';
import { inTurn } from '@/components/shared/inTurn';
import { Choice, Editor, Field } from '@/components/shared/ManagementUi';
import { api, type useOperationsAction } from '@/pages/operations/useOperations';
import type { ConnectionNamer } from '../management/connectionNames';
import { DisabledModels } from '../management/DisabledModels';
import { saveSiteDisabledModels, useResourceAction, useSites } from '../management/resourceQueries';
import { readModels } from '../operations/readModels';
import { MissingTokens } from './MissingTokens';
import { downloadJson, type RouteItem } from './routePresentation';
import type { MissingToken } from './useRouteHints';

function SiteModelExclusions({ close }: { close: () => void }) {
  const [site, setSite] = useState('');
  const [models, setModels] = useState<string[] | null>(null);
  const sites = useSites();
  const action = useResourceAction();
  const save = async (disabled: string[]) => {
    const saved = await action.run(
      (options) => inTurn(() => saveSiteDisabledModels(Number(site), disabled, options)),
      ['sites', 'models', 'routes'],
      '禁用的模型已保存',
    );
    if (saved) close();
  };
  return (
    <Editor
      title="按站点禁用模型"
      draft={models}
      saving={action.busy}
      error={sites.error ?? (action.error || null)}
      onClose={close}
      onSave={models ? () => void save(models) : undefined}
    >
      <Field label="站点">
        <Choice
          label="选择站点"
          placeholder="选择站点"
          value={site}
          disabled={action.busy}
          onChange={(id) => {
            setSite(id);
            setModels(null);
          }}
          options={(sites.data ?? []).map((row) => ({
            value: String(row.id),
            label: row.name,
            translate: false,
          }))}
        />
      </Field>
      {site && (
        <DisabledModels
          key={site}
          siteId={Number(site)}
          values={models}
          onChange={setModels}
        />
      )}
    </Editor>
  );
}

/** 重新读取所有连接的模型，再按结果生成路由。 */
export function rebuildRoutes(action: ReturnType<typeof useOperationsAction>) {
  return action.run(
    async (options, say, wait) => {
      const started: unknown = await inTurn(() => api.rebuildRoutes(true, false, options));
      return readModels(isRecord(started) ? started.jobId : undefined, options, say, wait);
    },
    ['routes', 'models', 'accounts', 'tokens'],
    '路由已重新生成',
  );
}

/** 少用的维护操作收进菜单，进度和结果用提示说明。 */
export function RouteActions({
  routes,
  missingTokens,
  nameOf,
  action,
}: {
  routes: readonly RouteItem[];
  missingTokens: MissingToken[];
  nameOf: ConnectionNamer;
  action: ReturnType<typeof useOperationsAction>;
}) {
  const [editSites, setEditSites] = useState(false);
  const [showMissing, setShowMissing] = useState(false);
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            aria-label="更多操作"
            disabled={action.busy}
          >
            <Ellipsis />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem onSelect={() => void rebuildRoutes(action)}>
            <RefreshCw />
            刷新模型并重新生成
          </DropdownMenuItem>
          <DropdownMenuItem
            onSelect={() =>
              void action.run(api.refreshRouteDecisionSnapshots, ['routes'], '选中概率已更新')
            }
          >
            <Percent />
            重新计算选中概率
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => setEditSites(true)}>
            <Ban />
            按站点禁用模型
          </DropdownMenuItem>
          {missingTokens.length > 0 && (
            <DropdownMenuItem onSelect={() => setShowMissing(true)}>
              <KeyRound />
              缺少令牌的连接
              <span className="cb-faint ml-auto pl-3 text-xs tabular-nums">{missingTokens.length}</span>
            </DropdownMenuItem>
          )}
          <DropdownMenuItem
            onSelect={() => {
              downloadJson('metapi-routes', routes);
              toast.success(`已导出 ${routes.length} 条路由`);
            }}
          >
            <Download />
            导出全部
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Drawers>
        {showMissing && <MissingTokens items={missingTokens} nameOf={nameOf} onClose={() => setShowMissing(false)} />}
        {editSites && <SiteModelExclusions close={() => setEditSites(false)} />}
      </Drawers>
    </>
  );
}
