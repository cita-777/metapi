export const DROPPED_ANNOUNCEMENT_TAGS = new Set(['script', 'style', 'iframe', 'object', 'embed', 'link', 'meta']);

// 输出普通文本给 React；解析用的文档始终不插入页面，也不带入事件属性。
// 与富文本公告共享丢弃规则，但程序日志不需要加载 Markdown 渲染器。
export function announcementPlainText(content: string | null | undefined): string {
  if (!content) return '';
  const withBreaks = content
    .replace(/<\/(?:td|th)\s*>/gi, ' ')
    .replace(/<br\s*\/?\s*>|<\/?(?:p|div|li|h[1-6]|table|tr|blockquote|pre)\b[^>]*>/gi, '\n');
  let text: string;
  if (typeof DOMParser === 'function') {
    const doc = new DOMParser().parseFromString(withBreaks, 'text/html');
    doc.querySelectorAll([...DROPPED_ANNOUNCEMENT_TAGS].join(',')).forEach((node) => node.remove());
    text = doc.body.textContent ?? '';
  } else {
    text = withBreaks
      .replace(/<(script|style|iframe|object|embed)\b[^>]*>[\s\S]*?<\/\1\s*>/gi, '')
      .replace(/<[^>]+>/g, ' ');
  }
  return text.replace(/\r\n?/g, '\n').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

/** 列表里的一段预览：去掉 HTML 和 Markdown 记号，连成一行。 */
export function announcementPreview(content: string | null | undefined): string {
  return announcementPlainText(content)
    .replace(/^\s*(?:```|~~~).*$/gm, '')
    .replace(/^\s*(?:#{1,6}|>|[-*+])\s+/gm, '')
    .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
    .replace(/\*\*|~~|`/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}
