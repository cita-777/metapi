import type { Layout, Rect, TextBox } from './invariants';

const controls = [
  'a[href]', 'button', 'input', 'select', 'textarea', 'summary', '[contenteditable=true]',
  '[tabindex]:not([tabindex="-1"])', '[role=button]', '[role=link]', '[role=switch]',
  '[role=checkbox]', '[role=radio]', '[role=combobox]', '[role=tab]', '[role=menuitem]',
].join(',');

// 不使用框架随机生成的 ID。只在同名兄弟间补序号。
function pathOf(element: Element): string {
  const channel = element.getAttribute('data-channel-conn');
  if (channel) return '[data-channel-conn="' + CSS.escape(channel) + '"]';
  const parent = element.parentElement;
  if (!parent || element.matches('main, [data-workbench-modal]')) {
    return element.matches('[data-workbench-modal]') ? '[data-workbench-modal]' : element.localName;
  }
  const siblings = [...parent.children].filter(item => item.localName === element.localName);
  const index = siblings.length > 1 ? ':nth-of-type(' + (siblings.indexOf(element) + 1) + ')' : '';
  return pathOf(parent) + ' > ' + element.localName + index;
}

export function alternatives(element: Element): string[] {
  const values: string[] = [];
  // 只认当前元素或包裹它的控件。弹窗引用自身标题作名称，不能证明截断的标题有替代文本。
  const trigger = element.parentElement?.closest(controls + ', [title], [data-slot="tooltip-trigger"]');
  for (const node of [element, trigger]) {
    if (!node) continue;
    for (const name of ['title', 'aria-label']) {
      const value = node.getAttribute(name);
      if (value) values.push(value);
    }
    for (const name of ['aria-labelledby', 'aria-describedby']) {
      const ids = node.getAttribute(name);
      if (!ids) continue;
      const labels = ids.split(/\s+/).map(id => element.ownerDocument.getElementById(id));
      values.push(labels.map(label => {
        if (!label || element.contains(label) || label.contains(element)) return '';
        if (name === 'aria-describedby' && !label.matches('[role=tooltip], [data-slot=tooltip-content]')) return '';
        return label.textContent;
      }).join(' '));
    }
  }
  return values;
}

function textBox(element: HTMLElement): TextBox {
  const { scrollWidth, clientWidth } = element;
  return {
    path: pathOf(element), scrollWidth, clientWidth,
    text: element.innerText,
    ellipsis: getComputedStyle(element).textOverflow === 'ellipsis',
    alternatives: scrollWidth > clientWidth + 1 ? alternatives(element) : [],
  };
}

export function readLayout(root: Element, mobile: boolean): Layout {
  const layout: Layout = {
    mobile, viewportWidth: innerWidth, pageWidth: document.documentElement.scrollWidth,
    texts: [], boxes: [],
  };
  const containers = new Set<HTMLElement>();
  const range = document.createRange();

  // 用实际文字的每一行和控件热区做相交检测。表格横向滚动和省略号外面的文字不可见。
  function visit(element: Element, clip: Rect) {
    const style = getComputedStyle(element);
    if (style.display === 'none' || style.opacity === '0' || style.clip === 'rect(0px, 0px, 0px, 0px)' ||
        element.matches('.sr-only, script, style')) return;
    const rect = element.getBoundingClientRect();
    const visible = style.visibility === 'visible';
    function addBox(box: DOMRect, bounds: Rect, control = false) {
      const left = Math.max(bounds.left, box.left);
      const right = Math.min(bounds.right, box.right);
      const top = Math.max(bounds.top, box.top);
      const bottom = Math.min(bounds.bottom, box.bottom);
      if (right > left && bottom > top) layout.boxes.push({ path: pathOf(element), control, rect: { left, right, top, bottom } });
    }
    if (visible && element.matches(controls)) addBox(rect, clip, true);
    const bounds = {
      left: style.overflowX === 'visible' ? clip.left : Math.max(clip.left, rect.left),
      right: style.overflowX === 'visible' ? clip.right : Math.min(clip.right, rect.right),
      top: style.overflowY === 'visible' ? clip.top : Math.max(clip.top, rect.top),
      bottom: style.overflowY === 'visible' ? clip.bottom : Math.min(clip.bottom, rect.bottom),
    };
    for (const node of element.childNodes) {
      if (node instanceof Element) visit(node, bounds);
      if (!visible || !(node instanceof Text) || !node.data.trim()) continue;
      range.selectNodeContents(node);
      const rects = range.getClientRects();
      if (!rects.length) continue;
      for (const box of rects) addBox(box, bounds);
      // 行内 span 没有 clientWidth，测量承载文字的最近布局盒。
      let owner: Element | null = element;
      while (owner && ['contents', 'inline'].includes(getComputedStyle(owner).display)) owner = owner.parentElement;
      if (owner instanceof HTMLElement) containers.add(owner);
    }
  }

  visit(root, { left: -Infinity, right: Infinity, top: -Infinity, bottom: Infinity });
  layout.texts = [...containers].map(textBox);
  return layout;
}
