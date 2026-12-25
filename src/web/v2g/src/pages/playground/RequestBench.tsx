import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { Copy, X } from 'lucide-react';
import {
  api,
  type ManagedRoute,
  type MarketplaceModel,
  type ProxyTestMultipartFile,
  type ProxyTestRequestEnvelope,
} from '../../../../api';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/controls';
import { CorbelSegmented } from '@/components/ui/corbel-dashboard';
import { Textarea } from '@/components/ui/primitives';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import { FilePicker } from '@/components/shared/FilePicker';
import { LampStatus, Waiting } from '@/components/shared/Lamps';
import { Choice, copyText, Field, FormSection, Toggle } from '@/components/shared/ManagementUi';
import { ModelPicker } from '@/components/shared/ModelPicker';
import { cn } from '@/lib/utils';
import { isAbortError } from '../../../../components/useAsyncResource';
import { useIsMobile } from '../../../../components/useIsMobile';
import { readPlaygroundFile } from './readFile';
import {
  AccessFields,
  usableAccess,
  channelsFor,
  type AccessChoices,
  type RequestAccess,
} from './RequestOptions';
import {
  FILE_FIELDS,
  ID_LABELS,
  multipartFields,
  parseBody,
  REQUEST_KINDS,
  resultId,
  resultImages,
  suggestModel,
  templateDraft,
  textField,
  type RequestDraft,
  type RequestFormat,
  type RequestKind,
  type RequestMethod,
} from './requestKinds';
import { useI18n } from '@/i18n';
import { useProxyExecution } from './useProxyExecution';

const FORMATS: { value: RequestFormat; label: string }[] = [
  { value: 'json', label: 'JSON' },
  { value: 'multipart', label: 'Multipart' },
  { value: 'empty', label: '无正文' },
];
const METHODS: RequestMethod[] = ['POST', 'GET', 'DELETE'];

/** 直接调用各类接口：左边填请求，右边看响应。 */
export const RequestBench = memo(function RequestBench({
  active,
  model: conversationModel,
  models,
  routes,
  aliases,
  keys,
}: Pick<AccessChoices, 'keys'> & {
  /** 当前是否显示。隐藏时仍然挂载，进行中的任务继续执行。 */
  active: boolean;
  /** 对话里选的模型，原始请求默认用它。 */
  model: string;
  models: MarketplaceModel[] | null;
  routes: readonly ManagedRoute[];
  aliases: readonly string[];
}) {
  const { t } = useI18n();
  const execution = useProxyExecution();
  const stacked = useIsMobile(1023);
  const response = useRef<HTMLElement>(null);
  const [kind, setKind] = useState<RequestKind>('raw');
  /** 只存改过的请求。没改过的始终按模板生成。 */
  const [drafts, setDrafts] = useState<Partial<Record<RequestKind, RequestDraft>>>({});
  const [formats, setFormats] = useState<Partial<Record<RequestKind, RequestFormat>>>({});
  const [ids, setIds] = useState<Partial<Record<RequestKind, string>>>({});
  const [files, setFiles] = useState<Partial<Record<RequestKind, ProxyTestMultipartFile[]>>>({});
  const [removeVideo, setRemoveVideo] = useState(false);
  const [modes, setModes] = useState<Partial<Record<RequestKind, 'plain' | 'stream' | 'job'>>>({});
  const [access, setAccess] = useState<RequestAccess>({});
  const [localError, setLocalError] = useState<string | Error>('');
  const [downloading, setDownloading] = useState(false);
  const [showRequest, setShowRequest] = useState(false);
  /** 当前响应属于哪一类请求。切换类型时响应仍然留着。 */
  const [sentKind, setSentKind] = useState<RequestKind>('raw');
  const download = useRef<AbortController | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      download.current?.abort();
    };
  }, []);

  const template = useMemo(
    () => templateDraft(kind, suggestModel(kind, models ?? [], conversationModel), t),
    [t, kind, models, conversationModel],
  );
  const draft = drafts[kind] ?? template;
  const body = parseBody(draft.body);
  const text = textField(kind);
  const idLabel = ID_LABELS[kind];
  const attached = files[kind] ?? [];
  const model = typeof body?.model === 'string' ? body.model : '';
  const channels = useMemo(() => channelsFor(model, models ?? [], routes), [model, models, routes]);
  const currentAccess = usableAccess(access, { keys, channels }, models !== null);
  const mode = modes[kind] ?? 'plain';
  const setMode = (value: typeof mode) => setModes((current) => ({ ...current, [kind]: value }));
  // GET 和 DELETE 不能带正文。没有手动选格式时，按有没有文件判断。
  const format: RequestFormat =
    draft.method !== 'POST'
      ? 'empty'
      : (formats[kind] ??
        (attached.length > 0 || kind === 'edits' || kind === 'files' ? 'multipart' : 'json'));
  const setDraft = (patch: Partial<RequestDraft>) =>
    setDrafts((current) => ({ ...current, [kind]: { ...draft, ...patch } }));
  const setBodyField = (key: string, value: string) =>
    setDraft({ body: JSON.stringify({ ...body, [key]: value }, null, 2) });

  const run = (envelope?: ProxyTestRequestEnvelope, jobId?: string) => {
    setSentKind(kind);
    setShowRequest(false);
    // 窄屏上响应排在表单下面，发送后翻过去。
    if (stacked)
      response.current?.scrollIntoView?.({
        block: 'start',
        behavior: window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth',
      });
    void execution.run(envelope, jobId);
  };
  const downloadFile = async (id: string) => {
    if (download.current) return;
    const controller = new AbortController();
    download.current = controller;
    setDownloading(true);
    try {
      const file = await api.getProxyTestFileContentDataUrl(id, currentAccess, {
        signal: controller.signal,
      });
      const link = document.createElement('a');
      link.href = file.data;
      link.download = file.filename ?? id;
      link.click();
    } catch (error) {
      if (!controller.signal.aborted && !isAbortError(error))
        setLocalError(error instanceof Error ? error : '下载失败');
    } finally {
      download.current = null;
      if (mounted.current) setDownloading(false);
    }
  };
  const queryVideo = (id: string, remove = false) =>
    run({
      method: remove ? 'DELETE' : 'GET',
      path: `/v1/videos/${encodeURIComponent(id)}`,
      requestKind: 'empty',
      ...currentAccess,
    });
  const id = (ids[kind] ?? '').trim();
  const ready = idLabel
    ? id !== ''
    : draft.path.trim() !== '' &&
      (format === 'empty' || body !== null) &&
      (kind === 'raw' || !('model' in (body ?? {})) || model !== '') &&
      (kind !== 'files' || attached.length > 0);
  const busy = execution.running || downloading;
  const sendLabel =
    kind === 'download'
      ? downloading
        ? '下载中…'
        : '下载'
      : kind === 'video' && removeVideo
        ? '删除'
        : idLabel
          ? '查询'
          : '发送';
  const send = () => {
    if (!ready || busy) return;
    setLocalError('');
    if (kind === 'job') run(undefined, id);
    else if (kind === 'download') void downloadFile(id);
    else if (kind === 'video') queryVideo(id, removeVideo);
    else
      run({
        method: draft.method,
        path: draft.path.trim(),
        requestKind: format,
        stream: mode === 'stream',
        jobMode: mode === 'job',
        rawMode: format === 'json',
        ...(format === 'json' ? { rawJsonText: draft.body } : {}),
        ...(format === 'multipart' && body
          ? { multipartFields: multipartFields(body), multipartFiles: attached }
          : {}),
        ...currentAccess,
      });
  };
  const addFiles = async (picked: File[]) => {
    const names = FILE_FIELDS[kind];
    if (!names || picked.length === 0) return;
    setLocalError('');
    try {
      const read = await Promise.all(picked.map(readPlaygroundFile));
      if (!mounted.current) return;
      setFiles((current) => {
        const before = current[kind] ?? [];
        const added = read.map((file, index) => ({
          ...file,
          field: names[Math.min(before.length + index, names.length - 1)] ?? 'file',
        }));
        return { ...current, [kind]: [...before, ...added] };
      });
    } catch (error) {
      if (mounted.current) setLocalError(error instanceof Error ? error.message : '读取附件失败');
    }
  };
  const setAttached = (next: ProxyTestMultipartFile[]) =>
    setFiles((current) => ({ ...current, [kind]: next }));

  const createdId = resultId(execution.result);
  const next =
    createdId && sentKind === 'videos'
      ? { kind: 'video' as const, label: '查询进度' }
      : createdId && sentKind === 'files'
        ? { kind: 'download' as const, label: '下载这个文件' }
        : null;
  const error = localError || execution.error;
  const output = showRequest ? execution.request : execution.result;
  const outputText = useMemo(
    () => (output === null ? '' : JSON.stringify(output, null, 2)),
    [output],
  );
  const images = showRequest ? [] : resultImages(execution.result);

  const bodyField = (
    <Field
      label="请求正文"
      action={
        drafts[kind] && (
          <Button
            size="xs"
            variant="ghost"
            className="-my-1.5"
            onClick={() => setDrafts((current) => ({ ...current, [kind]: undefined }))}
          >
            恢复模板
          </Button>
        )
      }
    >
      <Textarea
        spellCheck={false}
        aria-invalid={body === null}
        className="max-h-96 min-h-36 font-mono text-xs leading-relaxed md:text-xs"
        value={draft.body}
        onChange={(event) => setDraft({ body: event.target.value })}
      />
      {body === null && (
        <span role="alert" className="text-xs text-[var(--cb-down)]">
          不是有效的 JSON 对象
        </span>
      )}
    </Field>
  );

  return (
    <div className="space-y-5">
      <div className="-mx-4 overflow-x-auto px-4 [scrollbar-width:none] lg:mx-0 lg:px-0">
        <CorbelSegmented
          tabs
          label="请求类型"
          items={REQUEST_KINDS}
          value={kind}
          onChange={(value) => {
            setKind(value);
            setLocalError('');
          }}
          className="min-w-max lg:w-full lg:min-w-0"
        />
      </div>
      <div className="grid gap-5 lg:grid-cols-2">
        <form
          className="cb-pane self-start p-6 max-sm:p-5"
          onSubmit={(event) => {
            event.preventDefault();
            send();
          }}
        >
          <fieldset disabled={busy} className="min-w-0 space-y-5">
            {idLabel ? (
              <>
                <Field label={idLabel}>
                  <Input
                    value={ids[kind] ?? ''}
                    onChange={(event) =>
                      setIds((current) => ({
                        ...current,
                        [kind]: event.target.value,
                      }))
                    }
                  />
                </Field>
                {kind === 'video' && (
                  <Field label="操作" group>
                    <Choice
                      tiles
                      label="操作"
                      value={removeVideo ? 'delete' : 'get'}
                      onChange={(value) => setRemoveVideo(value === 'delete')}
                      options={[
                        { value: 'get', label: '查询' },
                        { value: 'delete', label: '删除' },
                      ]}
                    />
                  </Field>
                )}
              </>
            ) : (
              <>
                {kind === 'raw' && (
                  <Field label="地址" group>
                    <div className="flex gap-2">
                      <Choice
                        label="HTTP 方法"
                        className="w-32 shrink-0"
                        value={draft.method}
                        onChange={(value) => setDraft({ method: value as RequestMethod })}
                        options={METHODS.map((value) => ({
                          value,
                          label: value,
                          translate: false,
                        }))}
                      />
                      <Input
                        aria-label="请求路径"
                        value={draft.path}
                        onChange={(event) => setDraft({ path: event.target.value })}
                      />
                    </div>
                  </Field>
                )}
                {kind !== 'files' && format !== 'empty' && (
                  <Field
                    label="模型"
                    action={
                      kind === 'search' &&
                      model !== '' && (
                        <Button
                          size="xs"
                          variant="ghost"
                          className="-my-1.5"
                          onClick={() => {
                            const { model: _model, ...rest } = body ?? {};
                            setDraft({ body: JSON.stringify(rest, null, 2) });
                          }}
                        >
                          自动选择
                        </Button>
                      )
                    }
                  >
                    <ModelPicker
                      allowCustom
                      value={model}
                      onValueChange={(value) => setBodyField('model', value)}
                      models={models}
                      aliases={aliases}
                      disabled={busy || body === null}
                      placeholder={kind === 'search' ? '自动选择' : '选择模型'}
                    />
                  </Field>
                )}
                {text && (
                  <Field label={text.label}>
                    <Textarea
                      disabled={body === null}
                      value={typeof body?.[text.key] === 'string' ? String(body[text.key]) : ''}
                      onChange={(event) => setBodyField(text.key, event.target.value)}
                    />
                  </Field>
                )}
                {FILE_FIELDS[kind] &&
                  format !== 'empty' &&
                  (kind !== 'raw' || format === 'multipart') && (
                    <Field
                      label={kind === 'videos' ? '参考图' : kind === 'edits' ? '图片' : '文件'}
                      group
                    >
                      {attached.length > 0 && (
                        <ul className="space-y-2">
                          {attached.map((file, index) => (
                            <li key={index} className="flex items-center gap-2">
                              {kind !== 'files' && (
                                <Input
                                  aria-label={`${file.name} 的字段名`}
                                  className="w-36 shrink-0"
                                  value={file.field}
                                  onChange={(event) =>
                                    setAttached(
                                      attached.map((item, at) =>
                                        at === index
                                          ? {
                                              ...item,
                                              field: event.target.value,
                                            }
                                          : item,
                                      ),
                                    )
                                  }
                                />
                              )}
                              <span
                                translate="no"
                                title={file.name}
                                className="min-w-0 flex-1 truncate text-sm"
                              >
                                {file.name}
                              </span>
                              <Button
                                size="icon-xs"
                                variant="ghost"
                                aria-label={`移除 ${file.name}`}
                                onClick={() =>
                                  setAttached(attached.filter((_, at) => at !== index))
                                }
                              >
                                <X />
                              </Button>
                            </li>
                          ))}
                        </ul>
                      )}
                      <FilePicker
                        label="选择文件"
                        multiple
                        onChange={(event) => {
                          const picked = Array.from(event.target.files ?? []);
                          // 清空后再次选择同一个文件也会触发。
                          event.target.value = '';
                          void addFiles(picked);
                        }}
                      />
                    </Field>
                  )}
                {kind === 'raw' && format !== 'empty' && bodyField}
              </>
            )}
            {kind !== 'job' && (
              <FormSection key={kind} title="高级设置">
                {kind === 'raw' && draft.method === 'POST' && (
                  <Field label="格式" group>
                    <Choice
                      tiles
                      label="格式"
                      value={format}
                      onChange={(value) =>
                        setFormats((current) => ({
                          ...current,
                          raw: value as RequestFormat,
                        }))
                      }
                      options={FORMATS.map((option) => ({
                        ...option,
                        translate: option.value === 'empty',
                      }))}
                    />
                  </Field>
                )}
                {!idLabel && kind !== 'raw' && bodyField}
                <AccessFields
                  access={currentAccess}
                  onChange={setAccess}
                  keys={keys}
                  channels={channels}
                />
                {!idLabel && (
                  <>
                    <Toggle
                      label="流式输出"
                      checked={mode === 'stream'}
                      onChange={(checked) => setMode(checked ? 'stream' : 'plain')}
                    />
                    <Toggle
                      label="异步任务"
                      hint="响应很慢时使用，避免连接超时"
                      checked={mode === 'job'}
                      onChange={(checked) => setMode(checked ? 'job' : 'plain')}
                    />
                  </>
                )}
              </FormSection>
            )}
          </fieldset>
          <Button type="submit" size="lg" className="mt-6 w-full" disabled={!ready || busy}>
            {sendLabel}
          </Button>
        </form>

        <section
          ref={response}
          aria-label="响应"
          className="cb-ocean cb-ink flex min-h-80 min-w-0 scroll-mt-24 flex-col lg:sticky lg:top-24 lg:max-h-[calc(100svh-7.5rem)]"
        >
          <header className="flex items-center gap-1 p-3">
            {[
              { value: false, label: '响应' },
              { value: true, label: t('请求', 'playground') },
            ].map((tab) => (
              <Button
                key={tab.label}
                size="sm"
                variant="ghost"
                aria-pressed={showRequest === tab.value}
                disabled={tab.value && !execution.request}
                className={cn(showRequest !== tab.value && 'opacity-55')}
                onClick={() => setShowRequest(tab.value)}
              >
                {tab.label}
              </Button>
            ))}
            <span className="ml-auto" />
            {execution.running && (
              <Button size="sm" variant="ghost" onClick={() => void execution.stop()}>
                停止
              </Button>
            )}
            {output !== null && (
              <Button
                size="icon-sm"
                variant="ghost"
                title="复制"
                aria-label={showRequest ? '复制请求' : '复制响应'}
                onClick={() => void copyText(outputText)}
              >
                <Copy />
              </Button>
            )}
          </header>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-auto px-6 pb-6">
            {!showRequest && execution.job && (
              <p role="status" className="flex flex-wrap items-center gap-x-2 text-sm">
                <LampStatus
                  state={
                    execution.job.status === 'succeeded'
                      ? 'on'
                      : execution.job.status === 'pending'
                        ? 'warn'
                        : 'error'
                  }
                >
                  <EnumLabel kind="jobStatus" value={execution.job.status} />
                </LampStatus>
                <span translate="no" className="cb-faint text-xs break-all">
                  {execution.job.jobId}
                </span>
              </p>
            )}
            {!showRequest && error && (
              <p role="alert" className="text-sm leading-relaxed break-words text-[var(--cb-down)]">
                <ErrorText error={error} expandable />
              </p>
            )}
            {!showRequest && next && !execution.running && (
              <Button
                size="sm"
                variant="tinted"
                className="self-start"
                onClick={() => {
                  setKind(next.kind);
                  setIds((current) => ({ ...current, [next.kind]: createdId }));
                }}
              >
                {next.label}
              </Button>
            )}
            {images.length > 0 && (
              <div className="grid gap-3 sm:grid-cols-2">
                {images.map((src, index) => (
                  <a key={index} href={src} target="_blank" rel="noreferrer">
                    <img
                      src={src}
                      alt={`生成结果 ${index + 1}`}
                      className="w-full rounded-[18px]"
                    />
                  </a>
                ))}
              </div>
            )}
            {output !== null ? (
              <pre
                translate="no"
                className="text-xs leading-relaxed break-words whitespace-pre-wrap"
              >
                {outputText}
              </pre>
            ) : execution.running ? (
              <Waiting label="正在等待响应…" />
            ) : (
              !error && active && <p className="cb-faint m-auto text-sm">发送后在这里看响应</p>
            )}
          </div>
        </section>
      </div>
    </div>
  );
});
