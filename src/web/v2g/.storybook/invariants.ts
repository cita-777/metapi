export type Rect = { left: number; top: number; right: number; bottom: number };

export type TextBox = {
  path: string;
  scrollWidth: number;
  clientWidth: number;
  ellipsis: boolean;
  text: string;
  alternatives: string[];
};

export type Box = { path: string; control?: boolean; rect: Rect };

export type Layout = {
  viewportWidth: number;
  pageWidth: number;
  mobile: boolean;
  texts: TextBox[];
  boxes: Box[];
};

export type Finding = {
  rule: 'text-overflow' | 'overlap' | 'page-overflow';
  path: string;
  measurements: Record<string, number>;
};

function normalize(text: string) {
  return text.replace(/\s+/g, ' ').trim();
}

export function checkLayout(layout: Layout): Finding[] {
  const findings: Finding[] = [];
  for (const { path, scrollWidth, clientWidth, ellipsis, text, alternatives } of layout.texts) {
    if (scrollWidth <= clientWidth + 1) continue;
    const full = normalize(text);
    if (ellipsis && full && alternatives.some(value => normalize(value).includes(full))) continue;
    findings.push({ rule: 'text-overflow', path, measurements: { scrollWidth, clientWidth } });
  }

  // 逐行扫描，避免长列表里两两比较所有行。忽略同一元素的多段文字和控件自身的标签。
  const boxes = [...layout.boxes].sort((a, b) => a.rect.top - b.rect.top);
  const seen = new Set<string>();
  for (const [i, a] of boxes.entries()) {
    for (let j = i + 1; j < boxes.length; j++) {
      const b = boxes[j];
      if (b.rect.top >= a.rect.bottom - 1) break;
      const width = Math.min(a.rect.right, b.rect.right) - Math.max(a.rect.left, b.rect.left);
      const height = Math.min(a.rect.bottom, b.rect.bottom) - b.rect.top;
      if (width <= 1 || height <= 1 || a.path === b.path) continue;
      if (a.control && b.path.startsWith(a.path + ' > ')) continue;
      if (b.control && a.path.startsWith(b.path + ' > ')) continue;
      const path = [a.path, b.path].sort().join(' ↔ ');
      if (seen.has(path)) continue;
      seen.add(path);
      findings.push({ rule: 'overlap', path, measurements: { width, height } });
    }
  }

  const { mobile, pageWidth, viewportWidth } = layout;
  if (mobile && pageWidth > viewportWidth) {
    findings.push({ rule: 'page-overflow', path: 'html', measurements: { pageWidth, viewportWidth } });
  }
  return findings;
}
