import { useState } from 'react';
import { useIsPresent } from 'motion/react';
import { formatDurationMs } from '../../../../domain/displayFormat';
import type { SiteProbeDetail } from '../../../../domain/operationsContracts';
import { useDomainResource } from '@/app/domainResources';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Choice, Editor, Field } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { Input } from '@/components/ui/controls';
import { connectionLabel } from './connectionState';
import { ResourceFeedback } from './ResourceFeedback';
import {
  api,
  modelNames,
  setSiteModelsDisabled,
  useResourceAction,
  type ManagementAccount,
  type ManagementSite,
} from './resourceQueries';

/** 服务器只把这两种结果加入禁用模型，跳过的模型不受影响。 */
const isDisabledBy = (detail: SiteProbeDetail) => detail.status === 'unsupported' || detail.status === 'inconclusive';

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
  const present = useIsPresent();
  const siteId = site.id;
  const usable = accounts.filter((account) => account.status === 'active');
  const [accountId, setAccountId] = useState<number | undefined>(() => (usable.find((account) => account.modelCount > 0) ?? usable[0])?.id);
  const [all, setAll] = useState(false);
  const [picked, setPicked] = useState<string | null>(null);
  const [latency, setLatency] = useState(
    site.postRefreshProbeLatencyThresholdMs > 0 ? String(site.postRefreshProbeLatencyThresholdMs) : '',
  );
  const [stream, setStream] = useState<AbortController | null>(null);
  const [probe, setProbe] = useState<{ siteId: number; details: SiteProbeDetail[]; complete: boolean } | null>(null);
  const receipt = probe?.siteId === siteId ? probe : null;
  const results = receipt?.complete ? receipt.details : null;
  const [restored, setRestored] = useState<string[]>([]);
  const action = useResourceAction();
  const models = useDomainResource(
    ['accounts'],
    async (signal) =>
      accountId === undefined
        ? modelNames(await api.getSiteAvailableModels(siteId, { signal }))
        : (await api.getManagementAccountModels(accountId, { signal })).models.map(({ name }) => name),
    { resourceKey: String(siteId) + ':' + (accountId ?? 'site'), enabled: usable.length > 0 },
  );
  const names = models.data ?? [];
  const model =
    picked ?? names.find((name) => name.toLowerCase() === site.postRefreshProbeModel.toLowerCase()) ?? names[0] ?? '';

  const test = () => {
    if (!present) return;
    void action.run(
      async (options, say) => {
        setProbe({ siteId, details: [], complete: false });
        setRestored([]);
        const params = {
          scope: all ? 'all' : 'single',
          ...(all ? {} : { modelName: model }),
          ...(latency ? { latencyThresholdMs: Number(latency) } : {}),
        } as const;
        if (accountId === undefined) {
          const controller = new AbortController();
          const signal = options.signal ? AbortSignal.any([controller.signal, options.signal]) : controller.signal;
          setStream(controller);
          try {
            const result = await api.streamSiteProbe(siteId, params, (count, total, detail) => {
              if (signal.aborted) return;
              say(`已测试 ${count} / ${total} 个模型`);
              if (detail) setProbe((current) => current?.siteId === siteId && !current.complete
                ? { ...current, details: [...current.details, detail] }
                : current);
            }, { signal });
            if (result.success && !signal.aborted) setProbe({ siteId, details: result.details, complete: true });
            return result;
          } catch (error) {
            if (controller.signal.aborted) throw new Error('已停止测试，请核对禁用模型');
            throw error;
          } finally {
            setStream(null);
          }
        }
        const result = await api.probeSiteNow(siteId, { ...params, accountId }, options, 'ordinary');
        if (result.success && !options.signal?.aborted) setProbe({ siteId, details: result.details, complete: true });
        return result;
      },
      ['sites', 'accounts', 'models', 'routes'],
      '',
    );
  };

  const disabled = new Set((results ?? [])
    .filter((detail) => isDisabledBy(detail) && !restored.includes(detail.modelName))
    .map(({ modelName }) => modelName));
  const restore = (modelNames: string[]) => {
    if (!present || !receipt?.complete || !modelNames.every((name) => disabled.has(name))) return;
    void action
      .run(
        (options) => setSiteModelsDisabled(receipt.siteId, modelNames, false, options, 'ordinary'),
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
      <ResourceFeedback loading={models.loading && !models.data} error={models.error} notice={action.notice} />
      {stream && <Button variant="secondary" onClick={() => stream.abort()}>停止测试</Button>}
      {usable.length === 0 ? (
        <p className="cb-muted text-sm">这个站点没有启用的连接</p>
      ) : (
        <>
          <Field label="使用的连接">
            <Choice
              label="使用的连接"
              value={String(accountId ?? 'auto')}
              disabled={action.busy}
              options={[...usable.map((account) => ({
                value: String(account.id),
                label: connectionLabel(account, site.name),
                translate: false,
              })), { value: 'auto', label: '由站点选择，显示实时进度' }]}
              onChange={(value) => {
                setAccountId(value === 'auto' ? undefined : Number(value));
                setPicked(null);
                setProbe(null);
              }}
            />
          </Field>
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
                { value: 'all', label: accountId !== undefined && names.length > 0 ? `全部 ${names.length} 个` : '全部模型' },
              ]}
              onChange={(value) => setAll(value === 'all')}
            />
          </Field>
          {!all && (
            <Field group label="模型" hint={accountId === undefined ? '所选连接没有这个模型时，站点会测试该连接的第一个可用模型' : undefined}>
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
      {receipt && (results || receipt.details.length > 0) && (
        <section aria-label="测试结果" className="space-y-2">
          <div className="flex min-h-8 items-center justify-between gap-3">
            <p role="status" className="text-control font-semibold">
              {results ? `${results.filter(({ status }) => status === 'supported').length} / ${results.filter(({ status }) => status !== 'skipped').length} 个可用` : '已返回的模型'}
            </p>
            {disabled.size > 1 && (
              <Button
                size="xs"
                variant="ghost"
                disabled={action.busy}
                onClick={() => restore([...disabled])}
              >
                全部恢复
              </Button>
            )}
          </div>
          <ul className="-mx-3">
            {[...receipt.details]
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
                          detail.reason ?? '测试未通过'
                        ) : (
                          '不是对话模型，没有测试'
                        )}
                      </p>
                    )}
                  </div>
                  {detail.latencyMs !== null && (
                    <span className="cb-faint shrink-0 text-xs tabular-nums">{formatDurationMs(detail.latencyMs)}</span>
                  )}
                  {results && isDisabledBy(detail) &&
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
