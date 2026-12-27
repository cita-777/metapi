import { useState } from 'react';
import { Ban, Plus, RefreshCw, RotateCcw, X } from 'lucide-react';
import { useDomainResource } from '@/app/domainResources';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { EmptyMessage, InnerHeading } from '@/components/shared/ManagementUi';
import { Button } from '@/components/ui/button';
import { SearchField } from '@/components/ui/controls';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/overlays';
import { useI18n } from '@/i18n';
import { cn } from '@/lib/utils';
import { formatDurationMs } from '../../../../domain/displayFormat';
import { ResourceFeedback } from './ResourceFeedback';
import {
  api,
  discoverModels,
  discoveredModelCount,
  setSiteModelsDisabled,
  useResourceAction,
  type ManagementAccount,
} from './resourceQueries';

const modelsReadMessage = (completed: Record<string, unknown>) =>
  `读取完成，发现 ${discoveredModelCount(completed) ?? 0} 个模型`;

/** 这一层的名字。英文要用复数，和表单里“模型”那一栏不是同一个词。 */
export const useModelsTitle = () => (useI18n().language === 'en' ? 'Models' : '模型');

/** 一次可以写几个，用逗号或换行隔开。模型名里可能有空格，不按空格分。 */
const namesIn = (text: string) => [
  ...new Set(text.split(/[\n,，]+/).map((name) => name.trim()).filter(Boolean)),
];

/** 一个连接能用的模型，是连接面板的第二层。输入框既能搜索，也能添加站点没有列出的模型。 */
export function AccountModels({
  account,
  onBack,
  sharedSite = false,
}: {
  account: ManagementAccount;
  onBack: () => void;
  sharedSite?: boolean;
}) {
  const resource = useDomainResource(
    ['accounts', 'models'],
    (signal) => api.getManagementAccountModels(account.id, { signal }),
    { resourceKey: account.id },
  );
  const action = useResourceAction();
  const title = useModelsTitle();
  const [query, setQuery] = useState('');
  /** 等待确认禁用的模型名。 */
  const [disabling, setDisabling] = useState<string | null>(null);
  const [asking, setAsking] = useState(false);
  const models = resource.data?.models ?? [];
  const names = namesIn(query);
  const needles = names.map((name) => name.toLowerCase());
  const shown = needles.length
    ? models.filter(({ name }) => needles.some((needle) => name.toLowerCase().includes(needle)))
    : models;
  const missing = resource.data
    ? names.filter((_, index) => models.every(({ name }) => name.toLowerCase() !== needles[index]))
    : [];
  const setDisabled = (name: string, disabled: boolean) => {
    void action.run(
      (options) => setSiteModelsDisabled(account.siteId, [name], disabled, options, account.oauthProvider ? undefined : 'ordinary'),
      ['sites', 'accounts', 'models', 'routes'],
      disabled ? '模型已在这个站点禁用' : '模型已恢复',
    );
  };
  const add = () => {
    if (action.busy || missing.length === 0) return;
    void action
      .run(
        (options) => api.addAccountAvailableModels(account.id, missing, options),
        ['accounts', 'models', 'routes'],
        `添加了 ${missing.length} 个模型`,
      )
      .then((result) => {
        if (result) setQuery('');
      });
  };
  return (
    <div className="space-y-3">
      <InnerHeading title={title} onBack={onBack}>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={action.busy}
          onClick={() => {
            void action.run(
              (options) => discoverModels(account.id, account.identityRevision, options),
              ['accounts', 'tokens', 'models', 'routes'],
              modelsReadMessage,
            );
          }}
        >
          <RefreshCw className={cn(action.busy && 'animate-spin')} />
          {action.busy ? '正在读取…' : '重新读取'}
        </Button>
      </InnerHeading>
      <SearchField
        aria-label="搜索或添加模型"
        placeholder={models.length > 0 ? `搜索 ${models.length} 个模型，或添加一个` : '添加站点没有列出的模型'}
        value={query}
        onValueChange={setQuery}
        // 输入框会丢掉换行，一次粘贴很多个时改用逗号隔开。
        onPaste={(event) => {
          const text = event.clipboardData.getData('text');
          if (!text.trim().includes('\n')) return;
          event.preventDefault();
          setQuery([query, ...namesIn(text)].filter(Boolean).join(', '));
        }}
        // 列表里已经有匹配的，回车就不替用户添加。
        onKeyDown={(event) => {
          if (event.key === 'Enter' && !event.nativeEvent.isComposing && shown.length === 0) add();
        }}
      />
      <ResourceFeedback
        loading={resource.loading && !resource.data}
        error={resource.error ?? action.error}
        notice={action.notice}
      />
      {sharedSite && <p className="cb-muted text-xs">共享站点不能在这里更改全站模型</p>}
      {resource.data && models.length === 0 && missing.length === 0 && <EmptyMessage>还没有读到模型</EmptyMessage>}
      <ul className="-mx-3">
        {shown.map((model) => (
          <li key={model.name} className="cb-line flex min-h-11 items-center gap-3 py-2 pr-1.5 pl-3">
            <BrandAvatar model={model.name} size={20} />
            <span
              translate="no"
              title={model.name}
              className={cn('min-w-0 flex-1 break-all line-clamp-2 text-sm', model.disabled && 'cb-faint line-through')}
            >
              {model.name}
            </span>
            {model.isManual && <span className="cb-faint shrink-0 text-xs">手工添加</span>}
            {model.latencyMs !== null && (
              <span className="cb-faint shrink-0 text-xs tabular-nums">{formatDurationMs(model.latencyMs)}</span>
            )}
            <span className="flex shrink-0">
              {model.isManual && (
                <Button
                  type="button"
                  size="icon-xs"
                  variant="ghost"
                  className="cb-reveal"
                  title="移除手工添加的模型"
                  aria-label={`移除 ${model.name}`}
                  disabled={action.busy}
                  onClick={() => {
                    void action.run(
                      (options) => api.removeAccountManualModels(account.id, [model.name], options),
                      ['accounts', 'models', 'routes'],
                      '手工模型已移除',
                    );
                  }}
                >
                  <X />
                </Button>
              )}
              <Button
                type="button"
                size="icon-xs"
                variant="ghost"
                className={cn(!model.disabled && 'cb-reveal')}
                // 禁用列表属于站点，同一站点的其他连接也跟着变。
                title={model.disabled ? '在整个站点恢复这个模型' : '在整个站点禁用这个模型'}
                aria-label={`${model.disabled ? '恢复' : '禁用'} ${model.name}`}
                disabled={action.busy || sharedSite}
                onClick={() => {
                  // 触屏看不到悬停提示，先说明影响整个站点。
                  if (!model.disabled && matchMedia('(pointer: coarse)').matches) {
                    setDisabling(model.name);
                    setAsking(true);
                  } else setDisabled(model.name, !model.disabled);
                }}
              >
                {model.disabled ? <RotateCcw /> : <Ban />}
              </Button>
            </span>
          </li>
        ))}
        {missing.length > 0 && (
          <li className="cb-line flex min-h-11 items-center gap-3 px-3 py-2">
            <span className="flex size-5 shrink-0 items-center justify-center text-muted-foreground" aria-hidden="true">
              <Plus className="size-4" />
            </span>
            <button
              type="button"
              data-line-main
              disabled={action.busy}
              onClick={add}
              className="min-w-0 flex-1 cursor-pointer text-left text-sm break-all outline-none"
            >
              {missing.length === 1 ? <>添加 <span translate="no" className="font-semibold">{missing[0]}</span></> : `添加 ${missing.length} 个模型`}
            </button>
            <span className="cb-faint shrink-0 text-xs">站点没有列出</span>
          </li>
        )}
      </ul>
      {disabling && (
        <AlertDialog open={asking} onOpenChange={setAsking}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>在整个站点禁用这个模型？</AlertDialogTitle>
              <AlertDialogDescription>
                <span translate="no" className="break-all">{disabling}</span> 在这个站点的所有连接上都会停用，可以再恢复。
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction onClick={() => setDisabled(disabling, true)}>禁用</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </div>
  );
}
