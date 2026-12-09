export const DROPPED_ANNOUNCEMENT_TAGS = new Set(['script', 'style', 'iframe', 'object', 'embed', 'link', 'meta']);

// 输出普通文本给 React；解析用的文档始终不插入页面，也不带入事件属性。
// 与富文本公告共享丢弃规则，但程序日志不需要加载 Markdown 渲染器。
export function announcementPlainText(content: string | null | undefined): string {
  if (!content) return '';
  const withBreaks = content.replace(/<br\s*\/?\s*>|<\/?(?:p|div|li|h[1-6])\b[^>]*>/gi, '\n');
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
