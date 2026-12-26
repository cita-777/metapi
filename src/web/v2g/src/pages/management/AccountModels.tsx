import { useState } from 'react';
import { Ban, RefreshCw, RotateCcw, X } from 'lucide-react';
import { useDomainResource } from '@/app/domainResources';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Editor, EmptyMessage, Field, FormSection } from '@/components/shared/ManagementUi';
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
import { Textarea } from '@/components/ui/primitives';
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

const SEARCHABLE_FROM = 12;

export const modelsReadMessage = (completed: Record<string, unknown>) =>
  `读取完成，发现 ${discoveredModelCount(completed) ?? 0} 个模型`;

/** 一个连接能用的模型。 */
export function AccountModels({
  account,
  onClose,
  sharedSite = false,
}: {
  account: ManagementAccount;
  onClose: () => void;
  sharedSite?: boolean;
}) {
  const resource = useDomainResource(
    ['accounts', 'models'],
    (signal) => api.getManagementAccountModels(account.id, { signal }),
    { resourceKey: account.id },
  );
  const action = useResourceAction();
  const [input, setInput] = useState('');
  const [query, setQuery] = useState('');
  /** 等待确认禁用的模型名。 */
  const [disabling, setDisabling] = useState<string | null>(null);
  const models = resource.data?.models ?? [];
  const needle = query.trim().toLowerCase();
  const shown = needle ? models.filter((model) => model.name.toLowerCase().includes(needle)) : models;
  const setDisabled = (name: string, disabled: boolean) => {
    void action.run(
      (options) => setSiteModelsDisabled(account.siteId, [name], disabled, options, account.oauthProvider ? undefined : 'ordinary'),
      ['sites', 'accounts', 'models', 'routes'],
      disabled ? '模型已在这个站点禁用' : '模型已恢复',
    );
  };
  const addManual = () => {
    void action
      .run(
        (options) =>
          api.addAccountAvailableModels(
            account.id,
            input.split('\n').map((model) => model.trim()).filter(Boolean),
            options,
          ),
        ['accounts', 'models', 'routes'],
        '手工模型已保存',
      )
      .then((result) => {
        if (result) setInput('');
      });
  };
  return (
    <Editor
      title="模型"
      description={<span translate="no">{account.displayName}</span>}
      onClose={onClose}
    >
      <div className="flex items-center gap-2">
        {models.length >= SEARCHABLE_FROM && (
          <SearchField
            aria-label="搜索模型"
            placeholder={`搜索 ${models.length} 个模型`}
            value={query}
            onValueChange={setQuery}
            className="min-w-0 flex-1"
          />
        )}
        <Button
          variant="secondary"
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
      </div>
      <ResourceFeedback
        loading={resource.loading && !resource.data}
        error={resource.error ?? action.error}
        notice={action.notice}
      />
      {sharedSite && <p className="cb-muted text-xs">共享站点不能在这里更改全站模型</p>}
      {resource.data && shown.length === 0 && (
        <EmptyMessage>{needle ? undefined : '还没有读到模型'}</EmptyMessage>
      )}
      {shown.length > 0 && (
        <ul className="-mx-3">
          {shown.map((model) => (
            <li key={model.name} className="cb-line flex min-h-11 items-center gap-3 px-3 py-2">
              <BrandAvatar model={model.name} size={20} />
              <span
                translate="no"
                title={model.name}
                className={cn('min-w-0 flex-1 break-all line-clamp-2 text-sm', model.disabled && 'cb-faint line-through')}
              >
                {model.name}
              </span>
              {model.latencyMs !== null && (
                <span className="cb-faint shrink-0 text-xs tabular-nums">{formatDurationMs(model.latencyMs)}</span>
              )}
              <Button
                size="icon-xs"
                variant="ghost"
                className={cn(!model.disabled && 'cb-reveal')}
                // 禁用列表属于站点，同一站点的其他连接也跟着变。
                title={model.disabled ? '在整个站点恢复这个模型' : '在整个站点禁用这个模型'}
                aria-label={`${model.disabled ? '恢复' : '禁用'} ${model.name}`}
                disabled={action.busy || sharedSite}
                onClick={() => {
                  // 触屏看不到悬停提示，先说明影响整个站点。
                  if (!model.disabled && matchMedia('(pointer: coarse)').matches) setDisabling(model.name);
                  else setDisabled(model.name, !model.disabled);
                }}
              >
                {model.disabled ? <RotateCcw /> : <Ban />}
              </Button>
              {model.isManual && (
                <Button
                  size="icon-xs"
                  variant="ghost"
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
            </li>
          ))}
        </ul>
      )}
      <FormSection title="手工添加模型">
        <Field label="站点没有列出但可以用的模型">
          <Textarea
            placeholder="每行一个模型名"
            value={input}
            onChange={(event) => setInput(event.target.value)}
          />
        </Field>
        <Button disabled={action.busy || !input.trim()} onClick={addManual}>
          添加
        </Button>
      </FormSection>
      {disabling && (
        <AlertDialog open onOpenChange={(open) => !open && setDisabling(null)}>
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
    </Editor>
  );
}
