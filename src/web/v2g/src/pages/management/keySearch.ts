import { RE2JS } from 're2js';
import type { ManagementDownstreamKey } from './resourceQueries';

export function tagNames(tags: readonly string[]) {
  const names = new Map<string, string>();
  for (const raw of tags) {
    const tag = raw.trim();
    if (tag && !names.has(tag.toLowerCase())) names.set(tag.toLowerCase(), tag);
  }
  return names;
}

export function matchesTags(key: ManagementDownstreamKey, tags: readonly string[], mode: 'all' | 'any') {
  if (!tags.length) return true;
  const assigned = new Set(key.tags.map((tag) => tag.toLowerCase()));
  return tags[mode === 'all' ? 'every' : 'some']((tag) => assigned.has(tag));
}

// 搜索词可来自分享链接。用非回溯引擎，无法编译的表达式按原文查找。
function regexMatcher(text: string) {
  const end = text.lastIndexOf('/');
  if (!text.startsWith('/') || end < 2) return null;
  const pattern = text.slice(1, end);
  if (pattern.length > 256) return null;
  const flags = text.slice(end + 1) || 'i';
  if (!/^[dgimsuy]+$/.test(flags) || new Set(flags).size !== flags.length) return null;
  const options = (flags.includes('i') ? RE2JS.CASE_INSENSITIVE : 0)
    | (flags.includes('s') ? RE2JS.DOTALL : 0)
    | (flags.includes('m') ? RE2JS.MULTILINE : 0);
  try {
    const expression = RE2JS.compile(pattern, options);
    return (value: string) => flags.includes('y') ? expression.matcher(value).lookingAt() : expression.test(value);
  } catch {
    return null;
  }
}

export function parseKeySearch(query: string) {
  const text = query.trim();
  const regex = regexMatcher(text);
  if (regex) return { inlineTags: [], matches: regex };
  const tags = text.split(/[\r\n,，]+/).map((tag) => tag.trim()).filter(Boolean);
  if (tags.length > 1 && !text.startsWith('/')) return { inlineTags: tags, matches: null };
  const needle = text.toLowerCase();
  return { inlineTags: [], matches: needle ? (value: string) => value.toLowerCase().includes(needle) : null };
}

export function keySearchText(key: ManagementDownstreamKey, routes: ReadonlyMap<number, string>) {
  return [
    key.name, key.description ?? '', key.keyMasked, key.groupName ?? '', ...key.tags, ...key.supportedModels,
    // 路由尚未读到或已删除时，编号不能代替名称参与搜索和全选。
    ...key.allowedRouteIds.map((id) => routes.get(id)).filter(Boolean),
  ].join(' ');
}
