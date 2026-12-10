import { FilePicker } from '@/components/shared/FilePicker';
import { useEffect, useRef, useState } from 'react';
import { Link, useSearchParams } from 'react-router-dom';
import { Send, Square, Copy, RotateCcw } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/primitives';
import { Input } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { Slider } from '@/components/ui/controls';
import {
  PageHeading,
  Section,
  Field,
  Choice,
  Toggle,
  copyText,
} from '@/components/shared/ManagementUi';
import { PiMascot, type PiState } from '@/components/shared/PiMascot';
import { ModelPicker } from '@/components/shared/ModelPicker';
import type { ConversationUploadedFile } from '../../../domain/modelTesterSession';
import {
  resolveConversationFileCapability,
  buildConversationFileAccept,
  buildConversationFileHint,
  isConversationUploadedFileSupported,
} from '../../../domain/conversationFileCapabilities';
import { AdvancedRequestPanel, readPlaygroundFile } from './playground/AdvancedRequestPanel';
import { api } from '../../../api';
import { useI18n } from '../../../i18n';
import { useDomainResource } from '@/app/domainResources';
import {
  buildConversationEnvelope,
  useConversation,
  type ConversationOptions,
} from './playground/useConversation';

export default function PlaygroundPage() {
  const { t } = useI18n();
  const resources = useDomainResource(['models', 'routes', 'downstreamKeys'], async (signal) => {
    const [models, routes, keys] = await Promise.all([
      api.getModelsMarketplace({ scope: 'known' }, { signal }),
      api.getManagementRoutes({ signal }),
      api.getManagementDownstreamKeys({ signal }),
    ]);
    return { models: models.models, routes, keys: keys.items };
  });
  const [params] = useSearchParams();
  const [modelId, setModelId] = useState(params.get('model') ?? '');
  const [prompt, setPrompt] = useState('你好，请介绍一下你的能力。');
  const [lastPrompt, setLastPrompt] = useState('');
  const [keyId, setKeyId] = useState('none');
  const [temperature, setTemperature] = useState(0.7);
  const [maxTokens, setMaxTokens] = useState(2048);
  const [system, setSystem] = useState('你是一位简洁、可靠的助手。');
  const [stream, setStream] = useState(true);
  const [protocol, setProtocol] = useState<ConversationOptions['protocol']>('openai');
  const [topP, setTopP] = useState(1);
  const [attachments, setAttachments] = useState<ConversationUploadedFile[]>([]);
  const [attachmentError, setAttachmentError] = useState('');
  const [frequencyPenalty, setFrequencyPenalty] = useState('');
  const [presencePenalty, setPresencePenalty] = useState('');
  const [seed, setSeed] = useState('');
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const capability = resolveConversationFileCapability(protocol);
  const [forcedChannelId, setForcedChannelId] = useState('none');
  const conversation = useConversation();
  useEffect(() => {
    if (!modelId && resources.data)
      setModelId(
        resources.data.routes.find(
          (route) => !/[?*]/.test(route.modelPattern) && !route.modelPattern.startsWith('re:'),
        )?.displayName ??
          resources.data.models[0]?.name ??
          '',
      );
  }, [modelId, resources.data]);
  const options: ConversationOptions = {
    model: modelId,
    system,
    temperature,
    topP,
    maxTokens,
    protocol,
    stream,
    ...(frequencyPenalty !== '' ? { frequencyPenalty: Number(frequencyPenalty) } : {}),
    ...(presencePenalty !== '' ? { presencePenalty: Number(presencePenalty) } : {}),
    ...(seed !== '' ? { seed: Number(seed) } : {}),
    ...(keyId !== 'none' ? { downstreamKeyId: Number(keyId) } : {}),
    ...(forcedChannelId !== 'none' ? { forcedChannelId: Number(forcedChannelId) } : {}),
  };
  const send = (text = prompt, retry = false) => {
    if (!modelId.trim() || (!text.trim() && !attachments.length && !retry)) return;
    setLastPrompt(text);
    void conversation.start(options, text, retry, attachments);
    if (!retry) setAttachments([]);
    setPrompt('');
  };

  const piState: PiState = conversation.running
    ? 'working'
    : conversation.error
      ? 'error'
      : conversation.messages.some((m) => m.role === 'assistant' && m.text)
        ? 'success'
        : 'idle';

  return (
    <div className="space-y-5">
      <PageHeading
        title="模型操练场"
        description="使用真实代理验证模型、参数和下游密钥权限。调用会产生实际用量。"
        action={
          <>
            <Button size="sm" variant="secondary" asChild>
              <Link to="/logs">查看使用日志</Link>
            </Button>
            <Button size="sm" variant="ghost" onClick={conversation.clear}>
              清空会话
            </Button>
          </>
        }
      />
      {resources.error && (
        <p role="alert" className="text-sm text-destructive">
          {resources.error.message}
          <Button variant="ghost" onClick={() => void resources.reload()}>
            重试加载
          </Button>
        </p>
      )}
      {params.get('fromLog') && (
        <p className="text-sm text-muted-foreground">日志未保存请求正文，这是同模型的新会话。</p>
      )}
      <div className="grid items-stretch gap-5 xl:grid-cols-[minmax(0,1fr)_20.5rem]">
        <Card material="thick" className="h-full min-w-0">
          <CardContent className="flex flex-1 flex-col gap-4">
            <div className="flex items-center gap-3 border-b border-[var(--cb-line)] pb-4">
              <PiMascot state={piState} size={46} follow />
              <div className="min-w-0">
                <p className="truncate text-sm font-semibold">
                  {modelId ? <span translate="no">{modelId}</span> : '选择模型'}
                </p>
                <p className="cb-faint text-xs">
                  {conversation.running
                    ? 'π 正在调度并流式生成…'
                    : conversation.error
                      ? '本次调用触发上游异常，可重试或检查路由'
                      : '真实多轮会话 · 费用与日志由服务端记录'}
                </p>
              </div>
            </div>
            <div
              aria-live="polite"
              className="flex min-h-[22rem] flex-1 flex-col gap-4 overflow-y-auto pr-1"
            >
              {conversation.messages.length === 0 ? (
                <div className="my-auto flex flex-col items-center gap-4 py-8 text-center">
                  <PiMascot state="idle" size={96} follow />
                  <p className="cb-muted text-sm">
                    选择模型，发送第一条消息，观察 π 的实时状态反馈。
                  </p>
                  <div className="flex flex-wrap justify-center gap-2">
                    {['解释什么是智能路由', '写一个 TypeScript 示例', '帮我总结今天的任务'].map(
                      (p) => (
                        <Button key={p} size="xs" variant="secondary" onClick={() => setPrompt(p)}>
                          {p}
                        </Button>
                      ),
                    )}
                  </div>
                </div>
              ) : (
                conversation.messages.map((m) => (
                  <div
                    key={m.id}
                    className={
                      m.role === 'user'
                        ? 'ml-auto w-fit max-w-[90%] rounded-[20px] rounded-br-sm bg-[var(--cb-pill)] px-4 py-3 text-[var(--cb-on-pill)]'
                        : 'max-w-[95%] rounded-[20px] rounded-bl-sm border border-[var(--cb-line)] bg-[var(--cb-surface-2)] px-4 py-3 text-[var(--cb-text)]'
                    }
                  >
                    <div
                      className={`mb-1.5 flex items-center justify-between gap-3 text-xs ${
                        m.role === 'user' ? 'text-[var(--cb-on-pill)]/75' : 'text-[var(--cb-muted)]'
                      }`}
                    >
                      <span className="font-semibold">{m.role === 'user' ? '你' : '助手'}</span>
                      {m.text && (
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          aria-label="复制消息"
                          className={
                            m.role === 'user'
                              ? 'text-[var(--cb-on-pill)]/80 hover:bg-white/15 hover:text-[var(--cb-on-pill)]'
                              : undefined
                          }
                          onClick={() => void copyText(m.text)}
                        >
                          <Copy />
                        </Button>
                      )}
                    </div>
                    {m.files?.map((file, index) => (
                      <p key={index} className="mb-1 text-xs">
                        附件：
                        <span translate="no">
                          {file.filename} {file.fileId ?? ''}
                        </span>
                      </p>
                    ))}
                    <p className="whitespace-pre-wrap break-words text-sm leading-7">
                      {m.text ? (
                        <span translate="no">{m.text}</span>
                      ) : m.status === 'stopped' ? (
                        '已停止，未收到文本。'
                      ) : m.status === 'error' ? (
                        '未收到文本。'
                      ) : (
                        '正在组织回复…'
                      )}
                    </p>
                  </div>
                ))
              )}
            </div>
            {conversation.error && (
              <div
                role="alert"
                className="flex flex-wrap items-center justify-between gap-2 rounded-2xl bg-[var(--cb-down-soft)] px-4 py-3 text-sm text-[var(--cb-down)]"
              >
                <p>{conversation.error}</p>
                <Button asChild size="xs" variant="secondary">
                  <Link to={`/routes?model=${encodeURIComponent(modelId)}`}>检查路由配置</Link>
                </Button>
              </div>
            )}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                send();
              }}
              className="mt-auto space-y-3 border-t border-[var(--cb-line)] pt-4"
            >
              <Textarea
                aria-label="输入消息"
                rows={3}
                value={prompt}
                onChange={(e) => setPrompt(e.target.value)}
                placeholder="输入消息，Enter 换行…"
              />
              <div className="space-y-2 text-xs">
                <FilePicker
                  label="会话附件"
                  multiple
                  accept={buildConversationFileAccept(capability)}
                  disabled={conversation.running}
                  onChange={(event) => {
                    const files = Array.from(event.target.files ?? []);
                    setAttachmentError('');
                    void Promise.all(files.map(readPlaygroundFile))
                      .then((items) => {
                        const next = items.map((item) => ({
                          filename: item.name,
                          mimeType: item.mimeType,
                          data: item.dataUrl,
                        }));
                        const rejected = next.filter(
                          (file) => !isConversationUploadedFileSupported(capability, file),
                        );
                        if (!mounted.current) return;
                        if (rejected.length)
                          setAttachmentError(
                            `当前协议不支持附件：${rejected.map((file) => file.filename).join('、')}`,
                          );
                        setAttachments((current) => [
                          ...current,
                          ...next.filter((file) =>
                            isConversationUploadedFileSupported(capability, file),
                          ),
                        ]);
                      })
                      .catch((error: unknown) => {
                        if (mounted.current)
                          setAttachmentError(
                            error instanceof Error ? error.message : '读取附件失败',
                          );
                      });
                  }}
                />
                <p className="cb-faint">{buildConversationFileHint(capability)}</p>
                {attachments.map((file, index) => (
                  <span key={index} className="mr-2 inline-flex items-center gap-1">
                    <span translate="no">{file.filename}</span>
                    <Button
                      size="xs"
                      variant="ghost"
                      onClick={() => setAttachments(attachments.filter((_, at) => at !== index))}
                    >
                      移除
                    </Button>
                  </span>
                ))}
                {attachmentError && (
                  <p role="alert" className="text-destructive">
                    {attachmentError}
                  </p>
                )}
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="cb-faint text-xs">
                  {conversation.usage
                    ? `输入 ${conversation.usage.input ?? '未知'} / 输出 ${conversation.usage.output ?? '未知'} Token`
                    : '用量尚未返回'}{' '}
                  · 费用以使用日志为准
                </span>
                <div className="flex gap-2">
                  {lastPrompt && !conversation.running && (
                    <Button size="sm" variant="secondary" onClick={() => send(lastPrompt, true)}>
                      <RotateCcw />
                      重试
                    </Button>
                  )}
                  {conversation.running ? (
                    <Button size="sm" variant="secondary" onClick={conversation.stop}>
                      <Square />
                      停止生成
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      type="submit"
                      disabled={(!prompt.trim() && !attachments.length) || !modelId.trim()}
                    >
                      <Send />
                      发送
                    </Button>
                  )}
                </div>
              </div>
            </form>
          </CardContent>
        </Card>

        <fieldset disabled={conversation.running} className="flex min-w-0 flex-col">
          <Section title="模型与请求参数" description="选择目标模型与采样参数，查看标准请求结构。">
            <ModelPicker value={modelId} onValueChange={setModelId} models={resources.data?.models ?? null} />
            <Field label="下游密钥">
              <Choice
                label="下游密钥"
                value={keyId}
                onChange={(id) => {
                  setKeyId(id);
                  if (id !== 'none') setForcedChannelId('none');
                }}
                options={[
                  { value: 'none', label: '管理员身份诊断' },
                  ...(resources.data?.keys ?? []).map((k) => ({
                    value: String(k.id),
                    label: `${k.name}${k.enabled ? '' : t('（已禁用）')}`,
                    translate: false,
                  })),
                ]}
              />
            </Field>
            <Field label="协议">
              <Choice
                label="协议"
                value={protocol}
                onChange={(value) =>
                  setProtocol(
                    value === 'claude' || value === 'gemini' || value === 'responses'
                      ? value
                      : 'openai',
                  )
                }
                options={[
                  { value: 'openai', label: 'OpenAI Chat' },
                  { value: 'responses', label: 'OpenAI Responses' },
                  { value: 'claude', label: 'Anthropic Messages' },
                  { value: 'gemini', label: 'Gemini' },
                ]}
              />
            </Field>
            <Field label="请求模型 / 别名">
              <Input value={modelId} onChange={(event) => setModelId(event.target.value)} />
            </Field>
            <Field label="管理员指定通道">
              <Choice
                label="指定通道"
                value={forcedChannelId}
                onChange={(id) => {
                  setForcedChannelId(id);
                  if (id !== 'none') setKeyId('none');
                }}
                options={[
                  { value: 'none', label: '按真实路由选择' },
                  ...[
                    ...new Map(
                      (resources.data?.routes ?? []).flatMap((route) =>
                        route.channels.map((channel) => [channel.id, channel] as const),
                      ),
                    ).values(),
                  ].map((channel) => ({
                    value: String(channel.id),
                    label: `#${channel.id} ${channel.account.username ?? channel.accountId} / ${channel.token?.name ?? channel.routeUnit?.name ?? t('直接凭据')} / ${channel.sourceModel ?? ''}`,
                    translate: false,
                  })),
                ]}
              />
            </Field>
            <p className="text-xs text-muted-foreground">
              下游密钥按其真实模型、路由与额度规则鉴权；与管理员指定通道互斥。
            </p>
            <Field label={`${t('核采样概率')} · ${topP.toFixed(2)}`}>
              <Slider
                aria-label={t('核采样概率')}
                value={[topP]}
                min={0}
                max={1}
                step={0.05}
                onValueChange={(value) => setTopP(value[0] ?? 1)}
              />
            </Field>
            <Field label={`${t('采样温度')} · ${temperature.toFixed(1)}`}>
              <Slider
                aria-label={t('采样温度')}
                value={[temperature]}
                onValueChange={(v) => setTemperature(v[0] ?? 0.7)}
                min={0}
                max={2}
                step={0.1}
                valueBubble
              />
            </Field>
            <Field label="最大输出 Token 数">
              <Input
                type="number"
                min={1}
                max={32768}
                value={maxTokens}
                onChange={(e) => setMaxTokens(Number(e.target.value))}
              />
            </Field>
            {(protocol === 'openai' || protocol === 'responses' || protocol === 'gemini') && (
              <Field label="随机种子（可选）">
                <Input
                  type="number"
                  value={seed}
                  onChange={(event) => setSeed(event.target.value)}
                />
              </Field>
            )}
            {protocol === 'openai' && (
              <>
                <Field label="频率惩罚（可选）">
                  <Input
                    type="number"
                    min={-2}
                    max={2}
                    step={0.1}
                    value={frequencyPenalty}
                    onChange={(event) => setFrequencyPenalty(event.target.value)}
                  />
                </Field>
                <Field label="存在惩罚（可选）">
                  <Input
                    type="number"
                    min={-2}
                    max={2}
                    step={0.1}
                    value={presencePenalty}
                    onChange={(event) => setPresencePenalty(event.target.value)}
                  />
                </Field>
              </>
            )}
            <Field label="系统提示词">
              <Textarea rows={3} value={system} onChange={(e) => setSystem(e.target.value)} />
            </Field>
            <div className="rounded-2xl border border-[var(--cb-line)] bg-[var(--cb-surface-2)] px-3.5 py-0.5">
              <Toggle
                label="流式输出"
                hint="停止会取消真实请求并保留已收到的内容"
                checked={stream}
                onChange={setStream}
              />
            </div>
            <details className="mt-auto border-t border-[var(--cb-line)] pt-3 text-xs">
              <summary className="cursor-pointer font-semibold text-[var(--cb-primary-ink)] hover:underline underline-offset-4">
                查看请求 JSON
              </summary>
              <pre className="mt-3 overflow-auto rounded-2xl border border-[var(--cb-line)] bg-[var(--cb-surface-2)] p-3.5 font-mono">
                {JSON.stringify(
                  buildConversationEnvelope(options, [
                    ...conversation.messages,
                    { id: 'draft', role: 'user', text: prompt || lastPrompt, files: attachments },
                  ]),
                  null,
                  2,
                )}
              </pre>
            </details>
          </Section>
        </fieldset>
      </div>
      <AdvancedRequestPanel options={options} prompt={prompt || lastPrompt} />
    </div>
  );
}
