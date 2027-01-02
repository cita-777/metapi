import geminiCli from './gemini-cli.json' with { type: 'json' };
import samples from './requests.json' with { type: 'json' };

// Metapi 的 search 和 rerank 接收两种独立协议，分别按官方文档提供最小请求。
// https://docs.perplexity.ai/api-reference/search-post
// https://docs.cohere.com/v1/reference/rerank
const documented = {
  search: { query: 'latest battery recycling policy' },
  rerank: { query: 'What is the capital of the United States?', documents: ['Washington, D.C.', 'New York City'] },
};

function bearerHeaders(token) {
  return { 'content-type': 'application/json', ...(token && { authorization: 'Bearer ' + token }) };
}

/** SDK 记录中的模型替换成临时路由名。凭据只在发请求时加入。 */
export function clientRequest(name, model, token = '') {
  if (Object.hasOwn(geminiCli, name)) {
    const { method, body } = structuredClone(geminiCli[name]);
    if ('model' in body) body.model = model;
    else body.request.model = 'models/' + model;
    return { method, path: name, headers: bearerHeaders(token), body };
  }
  if (Object.hasOwn(documented, name)) {
    return {
      method: 'POST', path: '/v1/' + name,
      headers: bearerHeaders(token),
      body: { ...structuredClone(documented[name]), ...(name === 'rerank' && { model }) },
    };
  }
  const sample = samples[name];
  if (!sample?.method) throw new Error('Unknown HTTP sample: ' + name);
  const { method, auth, headers, body } = structuredClone(sample);
  if (token) headers[auth] = auth === 'authorization' ? 'Bearer ' + token : token;
  let path = sample.path;
  if ('model' in body) body.model = model;
  else path = path.replace(/\/models\/[^:]+:/, () => '/models/' + encodeURIComponent(model) + ':');
  if (headers['content-type'] === 'multipart/form-data') {
    const form = new FormData();
    for (const [key, value] of Object.entries(body)) {
      form.append(key, typeof value === 'string' ? value
        : new File([Buffer.from(value.base64, 'base64')], value.name, { type: value.type }));
    }
    delete headers['content-type'];
    return { method, path, headers, body: form };
  }
  return { method, path, headers, body };
}

export function sendClient(base, { method, path, headers, body }) {
  return fetch(base + path, { method, headers, body: body instanceof FormData ? body : JSON.stringify(body) });
}

export function responsePreview(model) {
  return responseFrame('preview', model);
}

export function responseFrame(name, model) {
  const frame = samples[name];
  if (frame?.type !== 'response.create') throw new Error('Unknown WebSocket sample: ' + name);
  return { ...structuredClone(frame), model };
}

export function responseTurn(model, text, previousResponseId) {
  const frame = responseFrame('websocket', model);
  frame.input[0].content = text;
  return { ...frame, previous_response_id: previousResponseId };
}

export function toolHistory(format) {
  const { input, messages } = samples[format + 'History'].body;
  return structuredClone(input ? { input } : { messages });
}
