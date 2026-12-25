import type { MarketplaceModel, ProxyTestRequestEnvelope } from '../../../../api';

export type RequestKind =
  | 'raw'
  | 'embeddings'
  | 'search'
  | 'images'
  | 'edits'
  | 'videos'
  | 'video'
  | 'files'
  | 'download'
  | 'job';

export const REQUEST_KINDS: readonly { id: RequestKind; label: string }[] = [
  { id: 'raw', label: '原始请求' },
  { id: 'embeddings', label: '文本向量' },
  { id: 'search', label: '搜索' },
  { id: 'images', label: '图片生成' },
  { id: 'edits', label: '图片编辑' },
  { id: 'videos', label: '视频生成' },
  { id: 'video', label: '视频查询' },
  { id: 'files', label: '上传文件' },
  { id: 'download', label: '下载文件' },
  { id: 'job', label: '后台任务' },
];

/** 只要填一个编号的请求。 */
export const ID_LABELS: Partial<Record<RequestKind, string>> = {
  video: '视频 ID',
  download: '文件 ID',
  job: '任务 ID',
};

/** 可以带文件的请求，以及按顺序给文件起的字段名。最后一个名称用于后面所有文件。 */
export const FILE_FIELDS: Partial<Record<RequestKind, readonly string[]>> = {
  raw: ['file'],
  edits: ['image', 'mask'],
  videos: ['input_reference'],
  files: ['file'],
};

export type RequestMethod = ProxyTestRequestEnvelope['method'];
export type RequestFormat = ProxyTestRequestEnvelope['requestKind'];

export interface RequestDraft {
  method: RequestMethod;
  path: string;
  /** 请求正文。模型和输入都存在里面，表单上的两个输入框只是改它的字段。 */
  body: string;
}

interface Template {
  path: string;
  /** 正文里哪个字段是用户输入的内容。 */
  text?: { key: string; label: string };
  body: Record<string, unknown>;
}

const IMAGE_PROMPT = '一只坐在窗边看雪的橘猫，水彩风格';

const TEMPLATES: Partial<Record<RequestKind, Template>> = {
  raw: { path: '/v1/responses', body: { model: '', input: '你好' } },
  embeddings: {
    path: '/v1/embeddings',
    text: { key: 'input', label: '文本' },
    body: { model: '', input: '今天天气不错' },
  },
  search: {
    path: '/v1/search',
    text: { key: 'query', label: '搜索内容' },
    body: { query: '本周科技新闻', max_results: 10, allowed_domains: [], blocked_domains: [] },
  },
  images: {
    path: '/v1/images/generations',
    text: { key: 'prompt', label: '画面描述' },
    body: { model: '', prompt: IMAGE_PROMPT },
  },
  edits: {
    path: '/v1/images/edits',
    text: { key: 'prompt', label: '修改要求' },
    body: { model: '', prompt: '把背景换成海边' },
  },
  videos: {
    path: '/v1/videos',
    text: { key: 'prompt', label: '画面描述' },
    body: { model: '', prompt: IMAGE_PROMPT },
  },
  files: { path: '/v1/files', body: { purpose: 'assistants' } },
};

export function textField(kind: RequestKind): Template['text'] {
  return TEMPLATES[kind]?.text;
}

const IMAGE_MODEL = /image|dall-e|flux|seedream|cogview/i;
const MODEL_NAMES: Partial<Record<RequestKind, RegExp>> = {
  embeddings: /embed|bge|m3e/i,
  images: IMAGE_MODEL,
  edits: IMAGE_MODEL,
  videos: /video|sora|veo|kling|seedance/i,
};

/** 名称对得上这类请求的模型，优先选现在可用的。找不到时留空，由用户选。 */
export function suggestModel(
  kind: RequestKind,
  models: readonly MarketplaceModel[],
  conversationModel: string,
): string {
  if (kind === 'raw') return conversationModel;
  const pattern = MODEL_NAMES[kind];
  if (!pattern) return '';
  const matched = models.filter((model) => pattern.test(model.name));
  const usable = matched.find((model) => model.accounts.some((account) => account.available));
  return (usable ?? matched[0])?.name ?? '';
}

export function templateDraft(kind: RequestKind, model: string, translate = (text: string) => text): RequestDraft {
  const template = TEMPLATES[kind];
  if (!template) return { method: 'GET', path: '', body: '' };
  const example = Object.fromEntries(
    Object.entries(template.body).map(([key, value]) => [key, typeof value === 'string' ? translate(value) : value]),
  );
  const body = 'model' in example ? { ...example, model } : example;
  return { method: 'POST', path: template.path, body: JSON.stringify(body, null, 2) };
}

export function parseBody(body: string): Record<string, unknown> | null {
  try {
    const parsed: unknown = JSON.parse(body);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

/** 表单请求的字段只能是文字，其他类型写成 JSON。 */
export function multipartFields(body: Record<string, unknown>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(body).map(([key, value]) => [
      key,
      typeof value === 'string' ? value : JSON.stringify(value),
    ]),
  );
}

/** 响应里的图片，网址和 base64 都能预览。 */
export function resultImages(value: unknown): string[] {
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

/** 创建视频、上传文件后返回的编号，下一步查询或下载时要用。 */
export function resultId(value: unknown): string {
  return value && typeof value === 'object' && 'id' in value && typeof value.id === 'string'
    ? value.id
    : '';
}
