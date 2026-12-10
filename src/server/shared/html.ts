export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

export function collapseWhitespace(text: string): string {
  return text.replace(/\s+/g, ' ').trim();
}

export function extractHtmlTitle(html: string, mode: 'text' | 'markup'): string {
  const pattern = mode === 'text' ? /<title[^>]*>([^<>]*)<\/title>/i : /<title[^>]*>([\s\S]*?)<\/title>/i;
  const match = html.match(pattern);
  return match?.[1] ? collapseWhitespace(match[1]) : '';
}
