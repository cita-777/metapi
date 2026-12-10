import { useState } from 'react';
import { api } from '../../../../api';
import { useDomainResource } from '@/app/domainResources';
import { useOperationsAction } from '@/pages/operations/useOperations';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/primitives';
import { Choice, Editor } from '@/components/shared/ManagementUi';

function SiteModelExclusions({ close }: { close: () => void }) {
  const [site, setSite] = useState('');
  const [draft, setDraft] = useState<{ id: string; text: string } | null>(null);
  const sites = useDomainResource(['sites'], (signal) => api.getManagementSites({ signal }));
  const models = useDomainResource(
    ['sites', 'models'],
    async (signal) => {
      const result: { models: string[] } = await api.getSiteDisabledModels(Number(site), {
        signal,
      });
      return result.models;
    },
    { enabled: !!site, resourceKey: site },
  );
  const action = useOperationsAction();
  const value = draft?.id === site ? draft.text : (models.data ?? []).join('\n');
  return (
    <Editor
      title="站点模型排除"
      description="排除模型会影响该站点全部账号和路由；保存后重新计算路由。"
      onClose={close}
    >
      <Choice
        label="选择站点"
        value={site}
        onChange={setSite}
        options={[
          { value: '', label: '选择站点' },
          ...(sites.data ?? []).map((row) => ({
            value: String(row.id),
            label: `${row.name} #${row.id}`,
            translate: false,
          })),
        ]}
      />
      <Textarea
        aria-label="站点排除模型"
        rows={8}
        placeholder="每行一个实际模型名"
        value={value}
        disabled={!site || models.loading || action.busy}
        onChange={(event) => setDraft({ id: site, text: event.target.value })}
      />
      {(models.error || action.error) && (
        <p role="alert" className="text-destructive">
          {models.error?.message ?? action.error}
        </p>
      )}
      {action.notice && (
        <p role="status" className="text-sm">
          {action.notice}
        </p>
      )}
      <Button
        disabled={!site || action.busy || models.loading}
        onClick={() =>
          void action.run(
            (options) =>
              api.updateSiteDisabledModels(
                Number(site),
                [
                  ...new Set(
                    value
                      .split('\n')
                      .map((name) => name.trim())
                      .filter(Boolean),
                  ),
                ],
                options,
              ),
            ['sites', 'models', 'routes'],
            '站点模型排除已保存',
          )
        }
      >
        保存模型排除
      </Button>
    </Editor>
  );
}

export function RouteMaintenance({ selected }: { selected: string[] }) {
  const action = useOperationsAction();
  const [editSites, setEditSites] = useState(false);
  return (
    <div className="space-y-2">
      <div className="flex flex-wrap gap-2">
        <Button
          size="xs"
          variant="secondary"
          disabled={action.busy}
          onClick={() =>
            void action.run(
              (options) => api.rebuildRoutes(true, false, options),
              ['routes', 'models', 'accounts', 'tokens'],
              '模型刷新与路由重建已完成',
            )
          }
        >
          刷新模型并重建路由
        </Button>
        <Button
          size="xs"
          variant="secondary"
          disabled={action.busy}
          onClick={() =>
            void action.run(api.refreshRouteDecisionSnapshots, ['routes'], '路由决策已刷新')
          }
        >
          刷新决策快照
        </Button>
        <Button
          size="xs"
          variant="secondary"
          disabled={action.busy || !selected.length}
          onClick={() =>
            void action.run(
              async (options) => {
                const results = await Promise.allSettled(
                  selected.map((id) => api.clearRouteCooldown(Number(id), options)),
                );
                const failedItems = results.flatMap((result, index) =>
                  result.status === 'rejected'
                    ? [
                        {
                          id: selected[index],
                          message:
                            result.reason instanceof Error
                              ? result.reason.message
                              : String(result.reason),
                        },
                      ]
                    : [],
                );
                return {
                  success: !failedItems.length,
                  failedItems,
                  message: failedItems.length
                    ? `${results.length - failedItems.length} 项完成；${failedItems.map((item) => `${item.id}: ${item.message}`).join('；')}`
                    : `${results.length} 条路由冷却已清除`,
                };
              },
              ['routes'],
            )
          }
        >
          清除所选路由冷却（{selected.length}）
        </Button>
        <Button size="xs" variant="ghost" onClick={() => setEditSites(true)}>
          站点模型排除
        </Button>
      </div>
      {action.notice && (
        <p role="status" className="cb-muted text-xs">
          {action.notice}
        </p>
      )}
      {action.error && (
        <p role="alert" className="text-xs text-destructive">
          {action.error}
        </p>
      )}
      {editSites && <SiteModelExclusions close={() => setEditSites(false)} />}
    </div>
  );
}
