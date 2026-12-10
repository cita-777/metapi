import { FilePicker } from '@/components/shared/FilePicker';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { useEffect, useRef, useState } from 'react';
import { api, type ProxyTestMultipartFile, type ProxyTestRequestEnvelope } from '../../../../api';
import { buildFileUploadRequestEnvelope } from '../../../../domain/modelTesterSession';
import { Button } from '@/components/ui/button';
import { Input, Switch } from '@/components/ui/controls';
import { Textarea } from '@/components/ui/primitives';
import { Choice, Field, Section, copyText } from '@/components/shared/ManagementUi';
import { useProxyExecution } from './useProxyExecution';
import type { ConversationOptions } from './useConversation';

export function readPlaygroundFile(file: File): Promise<Omit<ProxyTestMultipartFile, 'field'>> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onerror = () => reject(reader.error ?? new Error('读取附件失败'));
    reader.onload = () =>
      resolve({
        name: file.name,
        mimeType: file.type || 'application/octet-stream',
        dataUrl: String(reader.result),
      });
    reader.readAsDataURL(file);
  });
}

const modes = [
  { value: 'raw', label: '原始请求' },
  { value: 'embeddings', label: '文本向量' },
  { value: 'search', label: '搜索' },
  { value: 'images', label: '图片生成' },
  { value: 'edits', label: '图片编辑' },
  { value: 'videos', label: '视频创建' },
  { value: 'video-status', label: '视频查询 / 删除' },
  { value: 'files', label: '文件上传 / 下载' },
];
function template(
  mode: string,
  model: string,
  input: string,
): { path: string; body: string; kind: ProxyTestRequestEnvelope['requestKind'] } {
  if (mode === 'embeddings')
    return {
      path: '/v1/embeddings',
      body: JSON.stringify({ model, input }, null, 2),
      kind: 'json',
    };
  if (mode === 'search')
    return {
      path: '/v1/search',
      body: JSON.stringify(
        {
          model: model || '__search',
          query: input,
          max_results: 10,
          allowed_domains: [],
          blocked_domains: [],
        },
        null,
        2,
      ),
      kind: 'json',
    };
  if (mode === 'images')
    return {
      path: '/v1/images/generations',
      body: JSON.stringify({ model, prompt: input }, null, 2),
      kind: 'json',
    };
  if (mode === 'edits')
    return {
      path: '/v1/images/edits',
      body: JSON.stringify({ model, prompt: input }, null, 2),
      kind: 'multipart',
    };
  if (mode === 'videos')
    return {
      path: '/v1/videos',
      body: JSON.stringify({ model, prompt: input }, null, 2),
      kind: 'json',
    };
  if (mode === 'video-status')
    return { path: `/v1/videos/${encodeURIComponent(input)}`, body: '', kind: 'empty' };
  if (mode === 'files')
    return {
      path: '/v1/files',
      body: JSON.stringify({ purpose: 'assistants' }, null, 2),
      kind: 'multipart',
    };
  return { path: '/v1/responses', body: JSON.stringify({ model, input }, null, 2), kind: 'json' };
}

function resultImages(value: unknown): string[] {
  if (!value || typeof value !== 'object' || !('data' in value) || !Array.isArray(value.data))
    return [];
  return value.data.flatMap((item: unknown) => {
    if (!item || typeof item !== 'object') return [];
    if ('url' in item && typeof item.url === 'string' && /^https?:\/\//i.test(item.url))
      return [item.url];
    if ('b64_json' in item && typeof item.b64_json === 'string')
      return [`data:image/png;base64,${item.b64_json}`];
    return [];
  });
}

export function AdvancedRequestPanel({
  options,
  prompt,
}: {
  options: ConversationOptions;
  prompt: string;
}) {
  const [mode, setMode] = useState('raw');
  const [path, setPath] = useState('/v1/responses');
  const [method, setMethod] = useState<ProxyTestRequestEnvelope['method']>('POST');
  const [kind, setKind] = useState<ProxyTestRequestEnvelope['requestKind']>('json');
  const [body, setBody] = useState('');
  const [stream, setStream] = useState(false);
  const [jobMode, setJobMode] = useState(false);
  const [files, setFiles] = useState<ProxyTestMultipartFile[]>([]);
  const [jobId, setJobId] = useState('');
  const [fileId, setFileId] = useState('');
  const [localError, setLocalError] = useState('');
  const [downloading, setDownloading] = useState(false);
  const download = useRef<AbortController | null>(null);
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      download.current?.abort();
    };
  }, []);
  const execution = useProxyExecution();
  const loadTemplate = (next: string) => {
    const selected = template(next, options.model, prompt);
    setMode(next);
    setPath(selected.path);
    setBody(selected.body);
    setKind(selected.kind);
    setMethod(next === 'video-status' ? 'GET' : 'POST');
    setStream(false);
    setLocalError('');
  };
  const send = () => {
    try {
      setLocalError('');
      const parsed: unknown = kind === 'empty' ? undefined : JSON.parse(body);
      if (kind !== 'empty' && (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)))
        throw new Error('请求正文必须是 JSON 对象');
      const fields =
        kind === 'multipart'
          ? Object.fromEntries(
              Object.entries(parsed as Record<string, unknown>).map(([key, value]) => [
                key,
                typeof value === 'string' ? value : JSON.stringify(value),
              ]),
            )
          : undefined;
      const envelope: ProxyTestRequestEnvelope = {
        method,
        path,
        requestKind: kind,
        stream,
        jobMode,
        rawMode: kind === 'json',
        ...(kind === 'json' ? { rawJsonText: body } : {}),
        ...(fields ? { multipartFields: fields, multipartFiles: files } : {}),
        ...(options.downstreamKeyId ? { downstreamKeyId: options.downstreamKeyId } : {}),
        ...(options.forcedChannelId ? { forcedChannelId: options.forcedChannelId } : {}),
      };
      void execution.run(envelope);
    } catch (error) {
      setLocalError(error instanceof Error ? error.message : '请求无效');
    }
  };
  const readFiles = async (list: FileList | null) => {
    try {
      const next = await Promise.all(
        Array.from(list ?? []).map(async (file, index) => ({
          ...(await readPlaygroundFile(file)),
          field:
            mode === 'edits'
              ? index === 0
                ? 'image'
                : 'mask'
              : mode === 'videos'
                ? 'input_reference'
                : 'file',
        })),
      );
      if (mounted.current) {
        setFiles(next);
        setKind('multipart');
      }
    } catch (error) {
      if (mounted.current) setLocalError(error instanceof Error ? error.message : '读取附件失败');
    }
  };
  const downloadFile = async () => {
    if (download.current || !fileId.trim()) return;
    const controller = new AbortController();
    download.current = controller;
    setDownloading(true);
    setLocalError('');
    try {
      const file = await api.getProxyTestFileContentDataUrl(
        fileId.trim(),
        { downstreamKeyId: options.downstreamKeyId, forcedChannelId: options.forcedChannelId },
        { signal: controller.signal },
      );
      const link = document.createElement('a');
      link.href = file.data;
      link.download = file.filename ?? fileId;
      link.click();
    } catch (error) {
      if (!controller.signal.aborted)
        setLocalError(error instanceof Error ? error.message : '下载失败');
    } finally {
      download.current = null;
      if (mounted.current) setDownloading(false);
    }
  };
  return (
    <Section
      title="高级请求与文件"
      description="沿用上方所选模型和身份，支持原始参数、图片、视频、搜索、异步任务与文件操作。"
    >
      <fieldset disabled={execution.running} className="min-w-0 space-y-3">
        <div className="flex flex-wrap gap-2">
          <Choice label="请求类型" value={mode} onChange={loadTemplate} options={modes} />
          <Button className="h-auto min-h-9 max-w-full whitespace-normal py-2 text-left" size="sm" variant="secondary" onClick={() => loadTemplate(mode)}>
            按当前模型与消息填入模板
          </Button>
        </div>
        <div className="flex flex-wrap gap-2">
          <Choice
            label="HTTP 方法"
            value={method}
            onChange={(value) => setMethod(value === 'GET' || value === 'DELETE' ? value : 'POST')}
            options={['POST', 'GET', 'DELETE'].map((value) => ({ value, label: value }))}
          />
          <Input
            className="min-w-56 flex-1 font-mono"
            aria-label="代理请求路径"
            value={path}
            onChange={(event) => setPath(event.target.value)}
          />
          <Choice
            label="请求格式"
            value={kind}
            onChange={(value) =>
              setKind(value === 'multipart' || value === 'empty' ? value : 'json')
            }
            options={[
              { value: 'json', label: 'JSON' },
              { value: 'multipart', label: 'Multipart' },
              { value: 'empty', label: '无正文' },
            ]}
          />
        </div>
        {kind !== 'empty' && (
          <Textarea
            aria-label="原始请求正文"
            rows={8}
            className="font-mono text-xs"
            value={body}
            onChange={(event) => setBody(event.target.value)}
            placeholder="JSON 请求正文或 Multipart 字段对象"
          />
        )}
        <Field label="上传文件">
          <FilePicker label="选择文件" multiple onChange={(event) => void readFiles(event.target.files)} />
        </Field>
        {files.map((file, index) => (
          <div key={`${file.name}:${index}`} className="flex items-center gap-2 text-xs">
            <Input
              aria-label={`${file.name} 字段名`}
              className="w-36"
              value={file.field}
              onChange={(event) =>
                setFiles(
                  files.map((row, at) =>
                    at === index ? { ...row, field: event.target.value } : row,
                  ),
                )
              }
            />
            <span translate="no" className="flex-1 truncate">{file.name}</span>
            <Button
              size="xs"
              variant="ghost"
              onClick={() => setFiles(files.filter((_, at) => at !== index))}
            >
              移除
            </Button>
          </div>
        ))}
        <div className="flex flex-wrap gap-5 text-sm">
          <label className="flex min-w-0 items-center gap-2">
            <Switch
              checked={stream}
              onCheckedChange={(value) => {
                setStream(value);
                if (value) setJobMode(false);
              }}
            />
            流式事件
          </label>
          <label className="flex min-w-0 items-center gap-2">
            <Switch
              checked={jobMode}
              onCheckedChange={(value) => {
                setJobMode(value);
                if (value) setStream(false);
              }}
            />
            异步任务
          </label>
        </div>
        <Button onClick={send} disabled={!path.trim()}>
          发送高级请求
        </Button>
      </fieldset>
      {execution.running && (
        <Button variant="secondary" onClick={() => void execution.stop()}>
          停止当前请求 / 任务
        </Button>
      )}
      {(localError || execution.error) && (
        <p role="alert" className="text-sm text-destructive">
          {localError || execution.error}
        </p>
      )}
      {execution.job && (
        <p role="status" className="text-xs">
          任务编号 <span translate="no">{execution.job.jobId}</span> · <EnumLabel kind="jobStatus" value={execution.job.status} />
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        <Input
          className="min-w-52 flex-1"
          aria-label="后台任务 ID"
          placeholder="后台任务 ID"
          value={jobId}
          onChange={(event) => setJobId(event.target.value)}
        />
        <Button
          variant="secondary"
          disabled={execution.running || !jobId.trim()}
          onClick={() => void execution.run(undefined, jobId.trim())}
        >
          查询并继续等待
        </Button>
      </div>
      <div className="flex flex-wrap gap-2">
        <Input
          className="min-w-52 flex-1"
          aria-label="文件 ID"
          placeholder="文件 ID"
          value={fileId}
          onChange={(event) => setFileId(event.target.value)}
        />
        <Button
          variant="secondary"
          disabled={downloading || !fileId.trim()}
          onClick={() => void downloadFile()}
        >
          下载文件
        </Button>
        {files[0] && (
          <Button
            variant="secondary"
            disabled={execution.running}
            onClick={() =>
              void execution.run({
                ...buildFileUploadRequestEnvelope(files[0]!),
                ...(options.downstreamKeyId ? { downstreamKeyId: options.downstreamKeyId } : {}),
              })
            }
          >
            上传首个文件
          </Button>
        )}
      </div>
      {execution.request && (
        <details>
          <summary className="cursor-pointer text-sm font-medium">实际请求</summary>
          <pre className="mt-2 max-h-72 overflow-auto rounded-2xl bg-[var(--cb-surface-2)] p-3 text-xs">
            {JSON.stringify(execution.request, null, 2)}
          </pre>
        </details>
      )}
      {execution.result !== null && (
        <>
          <div className="flex flex-wrap gap-3">
            {resultImages(execution.result).map((src, index) => (
              <a key={index} href={src} target="_blank" rel="noreferrer">
                <img
                  src={src}
                  alt={`生成结果 ${index + 1}`}
                  className="max-h-64 max-w-full rounded-2xl"
                />
              </a>
            ))}
          </div>
          <div className="flex items-center justify-between text-sm font-medium">
            原始响应 / 流式事件
            <Button
              size="xs"
              variant="ghost"
              onClick={() => void copyText(JSON.stringify(execution.result, null, 2))}
            >
              复制响应
            </Button>
          </div>
          <pre className="max-h-96 overflow-auto rounded-2xl bg-[var(--cb-surface-2)] p-3 text-xs">
            {JSON.stringify(execution.result, null, 2)}
          </pre>
        </>
      )}
    </Section>
  );
}
