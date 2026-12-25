import { memo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, Copy, Paperclip, Pencil, RotateCcw, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { ErrorText } from '@/components/shared/ErrorText';
import { Waiting } from '@/components/shared/Lamps';
import { copyText } from '@/components/shared/ManagementUi';
import { formatInteger } from '../../../../domain/displayFormat';
import { MarkdownContent } from '../../../../domain/siteAnnouncementPresentation';
import { isSendKey } from './sendKey';
import { splitThinking, type ConversationUsage, type Message } from './useConversation';

function usageText(usage: ConversationUsage): string {
  const parts = [
    usage.input === null ? '' : `输入 ${formatInteger(usage.input)}`,
    usage.output === null ? '' : `输出 ${formatInteger(usage.output)}`,
  ].filter(Boolean);
  return parts.length > 0 ? `${parts.join('，')} Token` : '';
}

function Question({
  message,
  onResend,
  onRemove,
}: {
  message: Message;
  /** 正在回复时不能改动对话，不传。 */
  onResend?: (id: string, text: string) => void;
  onRemove?: (id: string) => void;
}) {
  const [draft, setDraft] = useState<string | null>(null);
  const ready = Boolean(onResend) && (draft?.trim() !== '' || (message.files?.length ?? 0) > 0);
  const resend = () => {
    if (draft === null || !ready) return;
    onResend?.(message.id, draft);
  };
  const files = message.files?.map((file, index) => (
    <span
      key={index}
      translate="no"
      title={file.filename ?? undefined}
      className="cb-muted inline-flex max-w-full items-center gap-1.5 text-xs"
    >
      <Paperclip className="size-3.5 shrink-0" />
      <span className="truncate">{file.filename}</span>
    </span>
  ));
  if (draft !== null)
    return (
      <form
        className="flex flex-col items-end gap-2 pl-12 max-sm:pl-0"
        onSubmit={(event) => {
          event.preventDefault();
          resend();
        }}
      >
        {files}
        <Textarea
          autoFocus
          aria-label="修改消息"
          value={draft}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            // 选输入法候选词时的 Esc 只取消候选。
            if (event.key === 'Escape' && !event.nativeEvent.isComposing && event.keyCode !== 229)
              setDraft(null);
            if (!isSendKey(event)) return;
            event.preventDefault();
            resend();
          }}
          className="max-h-[40svh] rounded-[22px] px-4.5 py-3 text-[0.9375rem]! leading-relaxed"
        />
        <div className="flex gap-2">
          <Button size="sm" variant="ghost" onClick={() => setDraft(null)}>
            取消
          </Button>
          <Button size="sm" type="submit" disabled={!ready}>
            重新发送
          </Button>
        </div>
      </form>
    );
  return (
    <div className="group/turn relative flex flex-col items-end gap-2 pl-12">
      {files}
      {message.text && (
        <p
          translate="no"
          className="cb-well max-w-full min-w-0 rounded-[22px] rounded-br-md px-4.5 py-3 text-[0.9375rem] leading-relaxed break-words whitespace-pre-wrap"
        >
          {message.text}
        </p>
      )}
      {/* 放在两段对话的间隔里，不占高度。 */}
      <div className="absolute top-full right-0 flex pt-0.5 text-muted-foreground opacity-0 group-hover/turn:opacity-100 focus-within:opacity-100 pointer-coarse:opacity-100">
        {message.text && (
          <Button
            size="icon-xs"
            variant="ghost"
            title="复制"
            aria-label="复制消息"
            onClick={() => void copyText(message.text)}
          >
            <Copy />
          </Button>
        )}
        {onResend && (
          <Button
            size="icon-xs"
            variant="ghost"
            title="修改"
            aria-label="修改消息"
            onClick={() => setDraft(message.text)}
          >
            <Pencil />
          </Button>
        )}
        {onRemove && (
          <Button
            size="icon-xs"
            variant="ghost"
            title="删除"
            aria-label="删除这一轮"
            onClick={() => onRemove(message.id)}
          >
            <Trash2 />
          </Button>
        )}
      </div>
    </div>
  );
}

function Reply({
  message,
  pending,
  usage,
  onRetry,
}: {
  message: Message;
  /** 正在等这条回复。 */
  pending: boolean;
  usage: ConversationUsage | null;
  /** 只有最后一条回复可以重试。 */
  onRetry?: () => void;
}) {
  const failed = message.status === 'error';
  const tokens = usage ? usageText(usage) : '';
  const split = splitThinking(message.text);
  const text = split.text;
  const reasoning = [message.reasoning, split.reasoning].filter(Boolean).join('\n\n');
  return (
    <article className="min-w-0">
      {message.model && (
        <p className="mb-2.5 flex items-center gap-2 text-control font-semibold">
          <BrandAvatar model={message.model} size={18} />
          <span translate="no" className="truncate">
            {message.model}
          </span>
        </p>
      )}
      {reasoning && (
        <Collapsible className="mb-2">
          <CollapsibleTrigger className="cb-faint group/thinking -ml-1 flex cursor-pointer items-center gap-1 rounded-md px-1 text-xs font-medium outline-none hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring">
            思考过程
            <ChevronDown className="size-3.5 transition-transform group-aria-expanded/thinking:rotate-180" />
          </CollapsibleTrigger>
          <CollapsibleContent>
            <p
              translate="no"
              className="cb-muted py-2 text-control leading-relaxed break-words whitespace-pre-wrap"
            >
              {reasoning}
            </p>
          </CollapsibleContent>
        </Collapsible>
      )}
      {text && <MarkdownContent content={text} className="cb-prose" />}
      {pending && !text && <Waiting label="正在回复…" />}
      {message.status === 'complete' && !text && (
        <p className="cb-muted text-sm">模型没有返回内容</p>
      )}
      {message.status === 'stopped' && <p className="cb-faint mt-2 text-sm">已停止</p>}
      {failed && (
        <div
          role="alert"
          className="mt-1 rounded-[18px] bg-[var(--cb-down-soft)] px-4.5 py-3.5 text-sm"
        >
          <p className="leading-relaxed break-words text-[var(--cb-down)]">
            <ErrorText error={message.error ?? '请求失败'} expandable />
          </p>
          <div className="mt-3 flex flex-wrap gap-2">
            {onRetry && (
              <Button size="xs" variant="secondary" onClick={onRetry}>
                <RotateCcw />
                重试
              </Button>
            )}
            <Button asChild size="xs" variant="secondary">
              <Link to={`/routes?model=${encodeURIComponent(message.model ?? '')}`}>检查路由</Link>
            </Button>
          </div>
        </div>
      )}
      {!pending && !failed && (
        <div className="-ml-2 mt-2 flex flex-wrap items-center gap-x-1 text-xs text-muted-foreground">
          {text && (
            <Button
              size="icon-xs"
              variant="ghost"
              title="复制"
              aria-label="复制回复"
              onClick={() => void copyText(text)}
            >
              <Copy />
            </Button>
          )}
          {onRetry && (
            <Button size="icon-xs" variant="ghost" title="重试" aria-label="重试" onClick={onRetry}>
              <RotateCcw />
            </Button>
          )}
          {tokens && (
            <Link
              to={`/logs?q=${encodeURIComponent(message.model ?? '')}`}
              title="查看使用日志"
              className="rounded-md px-2 tabular-nums underline-offset-4 outline-none hover:text-foreground hover:underline focus-visible:ring-2 focus-visible:ring-ring"
            >
              {tokens}
            </Link>
          )}
        </div>
      )}
    </article>
  );
}

export const Thread = memo(function Thread({
  messages,
  running,
  usage,
  onRetry,
  onResend,
  onRemove,
}: {
  messages: readonly Message[];
  running: boolean;
  /** 最后一次请求的用量。 */
  usage: ConversationUsage | null;
  onRetry: () => void;
  onResend: (id: string, text: string) => void;
  onRemove: (id: string) => void;
}) {
  return (
    <div aria-live="polite" aria-busy={running} className="space-y-8">
      {messages.map((message, index) => {
        if (message.role === 'user')
          return (
            <Question
              key={message.id}
              message={message}
              onResend={running ? undefined : onResend}
              onRemove={running ? undefined : onRemove}
            />
          );
        const last = index === messages.length - 1;
        return (
          <Reply
            key={message.id}
            message={message}
            pending={last && running}
            usage={last ? usage : null}
            onRetry={last && !running ? onRetry : undefined}
          />
        );
      })}
    </div>
  );
});
