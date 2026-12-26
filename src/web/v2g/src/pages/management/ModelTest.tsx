import { useState } from 'react';
import { formatDurationMs } from '../../../../domain/displayFormat';
import { useDomainResource } from '@/app/domainResources';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { ErrorText } from '@/components/shared/ErrorText';
import { Choice, Editor, Field } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { Input } from '@/components/ui/controls';
import { connectionLabel } from './connectionState';
import { ResourceFeedback } from './ResourceFeedback';
import {
  api,
  setSiteModelsDisabled,
  useResourceAction,
  type ManagementAccount,
  type ManagementSite,
} from './resourceQueries';

interface ProbeDetail {
  modelName: string;
  status: string;
  latencyMs: number | null;
  reason?: string;
}

/** 服务器只把这两种结果加入禁用模型，跳过的模型不受影响。 */
const isDisabledBy = (detail: ProbeDetail) => detail.status === 'unsupported' || detail.status === 'inconclusive';

/** 给站点的模型各发一次真实请求，看能不能用、要等多久。 */
export function ModelTest({
  site,
  accounts,
  onClose,
}: {
  site: ManagementSite;
  accounts: readonly ManagementAccount[];
  onClose: () => void;
}) {
  const usable = accounts.filter((account) => account.status === 'active');
  const [accountId, setAccountId] = useState(() => (usable.find((account) => account.modelCount > 0) ?? usable[0])?.id);
  const [all, setAll] = useState(false);
  const [picked, setPicked] = useState<string | null>(null);
  const [latency, setLatency] = useState(
    site.postRefreshProbeLatencyThresholdMs > 0 ? String(site.postRefreshProbeLatencyThresholdMs) : '',
  );
  const [results, setResults] = useState<ProbeDetail[] | null>(null);
  const [restored, setRestored] = useState<string[]>([]);
  const action = useResourceAction();
  const models = useDomainResource(
    ['accounts'],
    async (signal) =>
      accountId === undefined
        ? []
        : (await api.getManagementAccountModels(accountId, { signal })).models.map(({ name }) => name),
    { resourceKey: accountId ?? 'none' },
  );
  const names = models.data ?? [];
  const model =
    picked ?? names.find((name) => name.toLowerCase() === site.postRefreshProbeModel.toLowerCase()) ?? names[0] ?? '';

  const test = () => {
    void action.run(
      async (options) => {
        setResults(null);
        setRestored([]);
        const result: { success: boolean; error?: string; details: ProbeDetail[] } = await api.probeSiteNow(
          site.id,
          {
            scope: all ? 'all' : 'single',
            accountId,
            ...(all ? {} : { modelName: model }),
            ...(latency ? { latencyThresholdMs: Number(latency) } : {}),
          },
          options,
          'ordinary',
        );
        if (result.success) setResults(result.details);
        return result;
      },
      ['sites', 'accounts', 'models', 'routes'],
      '',
    );
  };

  const disabled = (results ?? []).filter((detail) => isDisabledBy(detail) && !restored.includes(detail.modelName));
  const restore = (modelNames: string[]) => {
    void action
      .run(
        (options) => setSiteModelsDisabled(site.id, modelNames, false, options, 'ordinary'),
        ['sites', 'accounts', 'models', 'routes'],
        '模型已恢复',
      )
      .then((result) => {
        if (result) setRestored((previous) => [...previous, ...modelNames]);
      });
  };

  return (
    <Editor
      title="测试模型"
      description={<span translate="no">{site.name}</span>}
      onClose={onClose}
      onSave={usable.length > 0 && (all ? names.length > 0 : model) ? test : undefined}
      saving={action.busy}
      saveLabel={results ? '再测一次' : '开始测试'}
      savingLabel="正在测试…"
      error={action.error}
    >
      <ResourceFeedback loading={models.loading && !models.data} error={models.error} />
      {usable.length === 0 ? (
        <p className="cb-muted text-sm">这个站点没有启用的连接</p>
      ) : (
        <>
          {usable.length > 1 && (
            <Field label="使用的连接">
              <Choice
                label="使用的连接"
                value={String(accountId)}
                options={usable.map((account) => ({
                  value: String(account.id),
                  label: connectionLabel(account, site.name),
                  translate: false,
                }))}
                onChange={(value) => {
                  setAccountId(Number(value));
                  setPicked(null);
                }}
              />
            </Field>
          )}
          <Field
            group
            label="测试范围"
            hint="每个模型会发一次真实请求，没有响应的会加入这个站点的禁用模型"
          >
            <Choice
              tiles
              label="测试范围"
              value={all ? 'all' : 'single'}
              options={[
                { value: 'single', label: '一个模型' },
                { value: 'all', label: names.length > 0 ? `全部 ${names.length} 个` : '全部模型' },
              ]}
              onChange={(value) => setAll(value === 'all')}
            />
          </Field>
          {!all && (
            <Field group label="模型">
              <Combobox
                aria-label="模型"
                translateLabels={false}
                options={names.map((name) => ({ value: name, label: name }))}
                value={model}
                onValueChange={setPicked}
              />
            </Field>
          )}
          <Field label="最大延迟（毫秒）" hint="超过后也算没有响应">
            <Input
              type="number"
              min={0}
              placeholder="不限"
              value={latency}
              onChange={(event) => setLatency(event.target.value)}
            />
          </Field>
        </>
      )}
      {results && (
        <section aria-label="测试结果" className="space-y-2">
          <div className="flex min-h-8 items-center justify-between gap-3">
            <p role="status" className="text-control font-semibold">
              {`${results.filter(({ status }) => status === 'supported').length} / ${results.filter(({ status }) => status !== 'skipped').length} 个可用`}
            </p>
            {disabled.length > 1 && (
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => restore(disabled.map(({ modelName }) => modelName))}
              >
                全部恢复
              </Button>
            )}
          </div>
          <ul className="-mx-3">
            {[...results]
              .sort((left, right) => Number(isDisabledBy(right)) - Number(isDisabledBy(left)))
              .map((detail) => (
                <li key={detail.modelName} className="cb-line flex min-h-11 items-center gap-3 px-3 py-2">
                  <BrandAvatar model={detail.modelName} size={20} />
                  <div className="min-w-0 flex-1">
                    <p translate="no" title={detail.modelName} className="truncate text-sm">
                      {detail.modelName}
                    </p>
                    {detail.status !== 'supported' && (
                      <p
                        className={
                          isDisabledBy(detail) ? 'text-xs break-words text-[var(--cb-down)]' : 'cb-faint text-xs'
                        }
                      >
                        {isDisabledBy(detail) ? (
                          <ErrorText error={detail.reason ?? '没有响应'} expandable />
                        ) : (
                          '不是对话模型，没有测试'
                        )}
                      </p>
                    )}
                  </div>
                  {detail.latencyMs !== null && (
                    <span className="cb-faint shrink-0 text-xs tabular-nums">{formatDurationMs(detail.latencyMs)}</span>
                  )}
                  {isDisabledBy(detail) &&
                    (restored.includes(detail.modelName) ? (
                      <span className="cb-faint shrink-0 text-xs">已恢复</span>
                    ) : (
                      <Button
                        size="xs"
                        variant="secondary"
                        aria-label={`恢复 ${detail.modelName}`}
                        disabled={action.busy}
                        onClick={() => restore([detail.modelName])}
                      >
                        恢复
                      </Button>
                    ))}
                </li>
              ))}
          </ul>
        </section>
      )}
    </Editor>
  );
}
