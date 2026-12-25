import { memo } from 'react';
import { Copy } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { LampRow } from '@/components/shared/Lamps';
import { copyText } from '@/components/shared/ManagementUi';
import { formatPrice } from '@/lib/modelPresentation';
import { formatCompactNumber, formatInteger } from '../../../../domain/displayFormat';
import { accessLamps, splitModelName } from './modelAccess';
import type { ModelConnection, ModelView } from './useModelsResources';

const NO_CONNECTIONS: readonly ModelConnection[] = [];

/** 一个模型：一盏灯是一个提供它的连接，右下角是上下文和价格。 */
export const ModelTile = memo(function ModelTile({
  model,
  connections = NO_CONNECTIONS,
  onOpen,
}: {
  model: ModelView;
  connections?: readonly ModelConnection[];
  onOpen: (id: string) => void;
}) {
  const [prefix, name] = splitModelName(model.id);
  const lamps = accessLamps(connections);
  const usable = lamps.filter((lamp) => lamp.state === 'on').length;
  const context = model.detail.contextLength;
  return (
    <article className="cb-pane cb-card flex h-full flex-col p-4 max-sm:p-3.5">
      <div className="flex items-start justify-between gap-2">
        <span data-dim={usable === 0 || undefined} className="inline-flex">
          <BrandAvatar model={model.id} size={32} />
        </span>
        <span className="cb-reveal -mt-1 -mr-1.5 inline-flex">
          <Button
            variant="ghost"
            size="icon-xs"
            title="复制模型名"
            aria-label={`复制 ${model.id}`}
            onClick={() => void copyText(model.id)}
          >
            <Copy />
          </Button>
        </span>
      </div>
      <button
        type="button"
        data-line-main
        title={model.id}
        translate="no"
        onClick={() => onOpen(model.id)}
        className="mt-3.5 line-clamp-2 text-[0.9375rem] leading-snug font-semibold break-words"
      >
        {prefix && <span className="cb-faint font-normal">{prefix}</span>}
        {name}
      </button>
      <div className="mt-auto pt-3" />
      <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1.5 text-xs">
        {lamps.length > 0 ? (
          <span title={`${usable} / ${lamps.length} 个连接可用`} className="relative inline-flex shrink-0">
            <LampRow items={lamps} max={8} />
            <span className="sr-only">{`${usable} / ${lamps.length} 个连接可用`}</span>
          </span>
        ) : (
          <span className="cb-faint">没有连接</span>
        )}
        <span className="cb-faint flex shrink-0 gap-2.5 tabular-nums">
          {context ? <span title={`上下文 ${formatInteger(context)} Token`}>{formatCompactNumber(context)}</span> : null}
          {model.input !== null && (
            <span title="每百万 Token 的输入 / 输出价格">
              {formatPrice(model.input)} / {formatPrice(model.output)}
            </span>
          )}
        </span>
      </div>
    </article>
  );
});
