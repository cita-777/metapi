import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { Drawers } from '@/components/shared/Drawers';
import { Editor, EmptyMessage, PageHeading } from '@/components/shared/ManagementUi';
import { ModelPicker } from '@/components/shared/ModelPicker';
import type { PiState } from '@/components/shared/PiMascot';
import { useDomainResource } from '@/app/domainResources';
import { useSidebar } from '@/components/ui/sidebar';
import { cn } from '@/lib/utils';
import { api, type ManagedRoute, type MarketplaceModel } from '../../../api';
import { getAuthSession, isCurrentAuthSession, type AuthSession } from '../../../authSession';
import { useIsMobile } from '../../../components/useIsMobile';
import type { ConversationUploadedFile } from '../../../domain/modelTesterSession';
import { useI18n } from '../../../i18n';
import { isConversationModel } from '../../../../shared/conversationModel';
import { ResourceFeedback } from './management/ResourceFeedback';
import { addConnectionPath } from './management/siteSetup';
import { Composer } from './playground/Composer';
import { RequestBench } from './playground/RequestBench';
import {
  channelsFor,
  conversationOptions,
  DEFAULT_SETTINGS,
  RequestOptions,
  usableAccess,
  type RequestAccess,
} from './playground/RequestOptions';
import { Thread } from './playground/Thread';
import {
  buildConversationEnvelope,
  useConversation,
  type Message,
} from './playground/useConversation';

const EXAMPLES = [
  '用一句话解释什么是智能路由',
  '写一个 TypeScript 防抖函数',
  '写一首关于冬天的短诗',
];
const VIEWS = [
  { id: 'chat', label: '对话' },
  { id: 'api', label: '接口' },
] as const;

const NONE: never[] = [];

/** 默认选一个现在就能对话的模型，第一次打开就可以直接发送。 */
function defaultModel(models: readonly MarketplaceModel[], routes: readonly ManagedRoute[]) {
  const conversational = models.filter((model) => isConversationModel(model.name));
  const usable = conversational.find((model) =>
    model.accounts.some(
      (account) =>
        account.available === true &&
        account.status === 'active' &&
        account.siteStatus === 'active',
    ),
  );
  return (
    usable?.name ??
    routes.find((route) => route.enabled && route.displayName)?.displayName ??
    conversational[0]?.name ??
    models[0]?.name ??
    ''
  );
}

/** 回复流出时跟着翻到页面底部；往上翻就停下，翻回底部再继续。返回立即跟随的函数。 */
function useFollowBottom(messages: readonly Message[], enabled: boolean) {
  const following = useRef(true);
  useEffect(() => {
    let last = window.scrollY;
    const onScroll = () => {
      const rest = document.documentElement.scrollHeight - window.innerHeight - window.scrollY;
      if (window.scrollY < last - 1) following.current = rest < 2;
      else if (rest < 60) following.current = true;
      last = window.scrollY;
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    return () => window.removeEventListener('scroll', onScroll);
  }, []);
  useLayoutEffect(() => {
    if (!enabled || !following.current || messages.length === 0) return;
    window.scrollTo({
      top: document.documentElement.scrollHeight,
      behavior: 'instant',
    });
  }, [messages, enabled]);
  return useCallback(() => {
    following.current = true;
  }, []);
}

interface Draft {
  session: AuthSession;
  messages: Message[];
  model: string;
  prompt: string;
  files: ConversationUploadedFile[];
  settings: typeof DEFAULT_SETTINGS;
  access: RequestAccess;
}
/** 离开页面时留下的对话，去检查路由再回来可以接着聊。只放在内存里，刷新或重新登录后不保留。 */
let left: Draft | null = null;

export default function PlaygroundPage() {
  const { t } = useI18n();
  const resources = useDomainResource(['models', 'routes', 'downstreamKeys'], async (signal) => {
    const [models, routes, keys] = await Promise.all([
      api.getModelsMarketplace({ scope: 'known' }, { signal }),
      api.getManagementRoutes({ signal }),
      api.getManagementDownstreamKeys({ signal }),
    ]);
    return {
      models: models.models,
      routes,
      keys: keys.items.filter((key) => key.enabled),
    };
  });
  const [params, setParams] = useSearchParams();
  const [fromLog] = useState(() => params.has('fromLog'));
  const compact = useIsMobile(1279);
  const [view, setView] = useState<(typeof VIEWS)[number]['id']>('chat');
  // 从模型或日志进来时指定了模型，开一段新的对话。
  const [resumed] = useState(() =>
    left && isCurrentAuthSession(left.session) && !params.get('model') ? left : null,
  );
  const [model, setModel] = useState(params.get('model') ?? resumed?.model ?? '');
  const [prompt, setPrompt] = useState(resumed?.prompt ?? '');
  const [files, setFiles] = useState<ConversationUploadedFile[]>(resumed?.files ?? []);
  const [settings, setSettings] = useState(resumed?.settings ?? DEFAULT_SETTINGS);
  const [access, setAccess] = useState<RequestAccess>(resumed?.access ?? {});
  const [optionsOpen, setOptionsOpen] = useState(false);
  const conversation = useConversation(resumed?.messages);
  const { messages, running } = conversation;
  const follow = useFollowBottom(messages, view === 'chat');

  // 只在数据第一次到位时填一次默认模型，之后以用户选的为准。
  const defaulted = useRef(Boolean(model));
  useEffect(() => {
    if (defaulted.current || !resources.data) return;
    const first = defaultModel(resources.data.models, resources.data.routes);
    if (!first) return;
    defaulted.current = true;
    setModel((current) => current || first);
  }, [resources.data]);
  // 指定的模型用过一次就从地址里去掉，离开再返回时才会恢复对话，而不是重新开始。
  const requested = params.get('model');
  useEffect(() => {
    if (requested === null) return;
    if (requested) setModel(requested);
    setParams(
      (current) => {
        const next = new URLSearchParams(current);
        next.delete('model');
        next.delete('fromLog');
        return next;
      },
      { replace: true },
    );
  }, [requested, setParams]);
  // 路由别名和模型名一样可以直接请求。
  const aliases = useMemo(
    () =>
      (resources.data?.routes ?? []).flatMap((route) =>
        route.enabled && route.displayName ? [route.displayName] : [],
      ),
    [resources.data],
  );
  const channels = useMemo(
    () => channelsFor(model, resources.data?.models ?? [], resources.data?.routes ?? []),
    [model, resources.data],
  );
  const keys = resources.data?.keys ?? NONE;
  const currentAccess = usableAccess(access, { keys, channels }, resources.data !== null);
  const noModels =
    resources.data !== null && resources.data.models.length === 0 && aliases.length === 0;
  const options = conversationOptions(model, settings, currentAccess);

  const send = (text: string) => {
    follow();
    void conversation.start(options, text, false, files);
    setFiles([]);
    setPrompt('');
  };
  /** 示例单独发送，已经写了一半的内容和附件留在输入框里。 */
  const sendExample = (text: string) => {
    follow();
    void conversation.start(options, text);
  };
  // Thread 只在消息变化时重绘，重试要读到最新的参数。
  const latest = useRef({ options, conversation, follow });
  latest.current = { options, conversation, follow };
  const draft = useRef<Omit<Draft, 'session'>>(undefined);
  draft.current = { messages, model, prompt, files, settings, access };
  useEffect(() => {
    const session = getAuthSession();
    return () => {
      if (!draft.current) return;
      left = {
        ...draft.current,
        session,
        // 还没回复完的请求会随页面停止。
        messages: draft.current.messages.map((message) =>
          message.role === 'assistant' && !message.status
            ? { ...message, status: 'stopped' }
            : message,
        ),
      };
    };
  }, []);
  const retry = useCallback(() => {
    const { options, conversation, follow } = latest.current;
    const question = conversation.messages.filter((message) => message.role === 'user').at(-1);
    if (!question) return;
    follow();
    void conversation.start(options, question.text, true);
  }, []);
  const resend = useCallback((id: string, text: string) => {
    const { options, conversation, follow } = latest.current;
    follow();
    void conversation.resend(options, id, text);
  }, []);
  const remove = useCallback((id: string) => latest.current.conversation.remove(id), []);

  const { isNarrow } = useSidebar();
  const started = messages.length > 0;
  const lastReply = messages.at(-1);
  const piState: PiState = running
    ? 'working'
    : lastReply?.status === 'error'
      ? 'error'
      : lastReply?.text
        ? 'success'
        : 'idle';
  const optionsChanged =
    JSON.stringify(settings) !== JSON.stringify(DEFAULT_SETTINGS) ||
    Object.keys(currentAccess).length > 0;
  const optionFields = optionsOpen && (
    <RequestOptions
      settings={settings}
      onChange={setSettings}
      access={currentAccess}
      onAccessChange={setAccess}
      keys={keys}
      channels={channels}
      request={buildConversationEnvelope(options, [
        ...messages,
        ...(prompt.trim() || files.length > 0
          ? [{ id: 'draft', role: 'user' as const, text: prompt, files }]
          : []),
      ])}
    />
  );
  const resetOptions = optionsChanged && (
    <Button
      size="xs"
      variant="ghost"
      onClick={() => {
        setSettings(DEFAULT_SETTINGS);
        setAccess({});
      }}
    >
      恢复默认
    </Button>
  );

  return (
    <div className="space-y-5">
      <PageHeading
        title="模型操练场"
        action={
          <>
            {view === 'chat' && started && (
              <Button size="sm" variant="ghost" onClick={conversation.clear}>
                清空会话
              </Button>
            )}
            <CorbelSegmented label="测试方式" items={VIEWS.map((item) => ({ ...item, label: t(item.label, 'playground') }))} value={view} onChange={setView} />
          </>
        }
      />
      <ResourceFeedback error={resources.error} retry={() => void resources.reload()} />

      {/* 两个视图只切换显示，不卸载：进行中的回复和已经填好的内容都要保留。 */}
      <div>
        <div className={cn(view !== 'chat' && 'hidden')}>
          {noModels ? (
            <EmptyMessage
              title="还没有可以调用的模型"
              state="idle"
              action={
                <Button asChild>
                  <Link to={addConnectionPath()}>添加连接</Link>
                </Button>
              }
            />
          ) : (
            <div className="flex items-start gap-8">
              {/* 高度铺满顶栏和标题以下的整屏，再盖住页面底部的留白。 */}
              <div className="-mb-6 flex min-h-[calc(100svh-10rem)] min-w-0 flex-1 flex-col lg:-mb-7">
                <div className="mx-auto w-full max-w-[44rem] flex-1 pb-8">
                  <Thread
                    messages={messages}
                    running={running}
                    usage={conversation.usage}
                    onRetry={retry}
                    onResend={resend}
                    onRemove={remove}
                  />
                </div>
                <div className="sticky bottom-0 z-10 bg-[var(--cb-bg)] pb-5 before:pointer-events-none before:absolute before:inset-x-0 before:bottom-full before:h-12 before:bg-linear-to-t before:from-[var(--cb-bg)] before:to-transparent">
                  <div className="mx-auto max-w-[44rem]">
                    <Composer
                      value={prompt}
                      onChange={setPrompt}
                      files={files}
                      onFilesChange={setFiles}
                      onSend={() => send(prompt)}
                      onStop={conversation.stop}
                      running={running}
                      ready={model.trim() !== ''}
                      started={started}
                      piState={piState}
                      protocol={settings.protocol}
                      optionsOpen={optionsOpen}
                      optionsChanged={optionsChanged}
                      onToggleOptions={() => setOptionsOpen(!optionsOpen)}
                      modelPicker={
                        // 手机上压回左侧弹性占位，让模型选择器占满剩余宽度且不挤扁左侧按钮。
                        <div className="flex min-w-0 flex-[999_1_0%] justify-end sm:flex-initial">
                          <ModelPicker
                            onInk
                            allowCustom
                            value={model}
                            // 手机上放不下完整名称，省去厂商前缀。
                            display={isNarrow ? model.slice(model.lastIndexOf('/') + 1) || model : undefined}
                            onValueChange={setModel}
                            models={resources.data?.models ?? null}
                            aliases={aliases}
                            placeholder="选择模型"
                            disabled={running}
                            className="h-9 w-auto max-w-full rounded-full border-0 bg-transparent pr-2.5 pl-3 focus-within:ring-2 focus-within:ring-ring sm:max-w-64 [&_input]:field-sizing-content [&_input]:font-semibold"
                            popupClassName="w-80"
                          />
                        </div>
                      }
                    />
                    {!started && (
                      <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
                        {EXAMPLES.map((example) => (
                          <Button
                            key={example}
                            size="sm"
                            variant="ghost"
                            disabled={!model}
                            className="cb-well font-medium text-muted-foreground hover:text-foreground"
                            onClick={() => sendExample(t(example))}
                          >
                            {example}
                          </Button>
                        ))}
                        <p className="cb-faint mt-2 w-full text-center text-xs">
                          {fromLog
                            ? '已选好同一个模型。日志不保存对话内容，请重新输入'
                            : '会真实调用模型并计费'}
                        </p>
                      </div>
                    )}
                  </div>
                </div>
                {/* 会话开始前把输入框撑在屏幕中间，开始后让它落到底部。 */}
                <div
                  className={cn(
                    'shrink-0 transition-[flex-grow] duration-700 ease-[cubic-bezier(0.16,1,0.3,1)] motion-reduce:transition-none',
                    started ? 'grow-0' : 'grow',
                  )}
                />
              </div>
              {optionsOpen && !compact && (
                <aside
                  aria-label="参数"
                  className="cb-pane sticky top-(--shell-top) max-h-[calc(100svh-var(--shell-top)-1.5rem)] w-80 shrink-0 self-start overflow-y-auto p-6"
                >
                  <div className="mb-5 flex min-h-8 items-center justify-between gap-3">
                    <h2 className="text-base font-semibold">参数</h2>
                    {resetOptions}
                  </div>
                  {optionFields}
                </aside>
              )}
            </div>
          )}
        </div>
        <div className={cn(view !== 'api' && 'hidden')}>
          <RequestBench
            active={view === 'api'}
            model={model}
            models={resources.data?.models ?? null}
            routes={resources.data?.routes ?? NONE}
            aliases={aliases}
            keys={keys}
          />
        </div>
      </div>
      <Drawers>
        {optionsOpen && compact && view === 'chat' && (
          <Editor title="参数" onClose={() => setOptionsOpen(false)} footer={resetOptions}>
            {optionFields}
          </Editor>
        )}
      </Drawers>
    </div>
  );
}
