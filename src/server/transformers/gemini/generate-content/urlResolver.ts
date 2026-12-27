import { stripTrailingSlashes } from '../../../../shared/urlNormalization.js';

export function removeGeminiQueryKey(params: URLSearchParams) {
  for (const name of [...params.keys()]) {
    if (name.toLowerCase() === 'key') params.delete(name);
  }
}

function resolveNativeUrl(baseUrl: string, apiVersion: string, suffix: string, search?: string | URLSearchParams) {
  const url = new URL(baseUrl);
  const basePath = stripTrailingSlashes(url.pathname).replace(/\/(?:openai(?:\/models)?|models)$/i, '');
  const versioned = /\/v\d+(?:beta)?(?:\/|$)/i.test(basePath)
    ? basePath
    : `${basePath}/${apiVersion.replace(/^\/+/, '')}`;
  url.pathname = versioned + suffix;

  // 下游参数覆盖站点默认值，同名的多个值逐个保留。
  const params = new URLSearchParams(url.search);
  const extra = new URLSearchParams(search);
  for (const name of extra.keys()) params.delete(name);
  for (const [name, value] of extra) params.append(name, value);
  removeGeminiQueryKey(params);
  url.search = params.toString();
  return url.href;
}

export function resolveGeminiNativeBaseUrl(baseUrl: string, apiVersion: string): string {
  return resolveNativeUrl(baseUrl, apiVersion, '');
}

export function resolveGeminiModelsUrl(baseUrl: string, apiVersion: string): string {
  return resolveNativeUrl(baseUrl, apiVersion, '/models');
}

export function resolveGeminiGenerateContentUrl(
  baseUrl: string,
  apiVersion: string,
  modelActionPath: string,
  search: string | URLSearchParams,
): string {
  return resolveNativeUrl(baseUrl, apiVersion, '/' + modelActionPath.replace(/^\/+/, ''), search);
}
