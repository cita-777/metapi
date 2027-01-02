import { clientRequest } from '../../../test/fixtures/clients/index.mjs';
import type samples from '../../../test/fixtures/clients/requests.json';
import type cli from '../../../test/fixtures/clients/gemini-cli.json';

type FormSample = 'videos' | 'videoUpload' | 'imageUpload' | 'variation';
type PostSample = Exclude<keyof typeof samples, `websocket${string}` | 'preview' | FormSample>
  | keyof typeof cli | 'search' | 'rerank';

// Fastify 的 JSON 注入使用和回环 HTTP 相同的客户端请求。测试只改动它关心的输入或兼容字段。
export function clientPost(name: PostSample, model: string, options: {
  text?: string;
  url?: string;
  headers?: Record<string, string | string[]>;
  payload?: Record<string, unknown>;
} = {}) {
  const { method, path, headers, body } = clientRequest(name, model);
  if (options.text !== undefined) {
    const input = body.request ?? body;
    if (typeof input.contents?.[0]?.parts?.[0]?.text === 'string') input.contents[0].parts[0].text = options.text;
    else if (typeof input.messages?.[0]?.content === 'string') input.messages[0].content = options.text;
    else if (typeof input.input === 'string') input.input = options.text;
    else throw new Error(`Sample ${name} has no single text input`);
  }
  return {
    method, url: options.url ?? path,
    headers: { ...headers, ...options.headers },
    payload: { ...body, ...options.payload },
  };
}

// 文件、字段名和元信息来自 SDK，multipart 边界由本次编码生成。
export async function clientForm(name: FormSample, model: string, options: {
  headers?: Record<string, string>;
  prompt?: string;
} = {}) {
  const { method, path, headers, body } = clientRequest(name, model);
  if (!(body instanceof FormData)) throw new Error(`Expected multipart request for ${name}`);
  if (options.prompt !== undefined) body.set('prompt', options.prompt);
  const encoded = new Response(body);
  return {
    method, url: path,
    headers: { ...headers, ...options.headers, 'content-type': encoded.headers.get('content-type')! },
    payload: Buffer.from(await encoded.arrayBuffer()),
  };
}
