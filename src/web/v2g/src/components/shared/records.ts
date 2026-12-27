import { useEffect } from 'react';

/**
 * 列表里能打开的记录。每条的主按钮带着 data-record，值相同的算同一种；正在看的那条带 aria-current。
 * 上下键、详情里的“上一条”“下一条”都从这里找相邻的一条。
 */
const RECORD = '[data-record]';

/** 正在看的那一条。 */
export const openRecord = (): HTMLElement | null =>
  document.querySelector<HTMLElement>(`${RECORD}[aria-current]`);

/** 一条记录占的整行或整张卡片。 */
export const recordRow = (record: HTMLElement): HTMLElement => record.closest<HTMLElement>('li, article') ?? record;

const alike = (record: HTMLElement): HTMLElement[] =>
  [...document.querySelectorAll<HTMLElement>(`${RECORD}:not(:disabled)`)].filter(
    (other) => other.dataset.record === record.dataset.record,
  );

/** 按次序的上一条和下一条。 */
export function besideOpen(): { previous?: HTMLElement; next?: HTMLElement } {
  const record = openRecord();
  if (!record) return {};
  const all = alike(record);
  const at = all.indexOf(record);
  return { previous: all[at - 1], next: all[at + 1] };
}

type Arrow = 'ArrowUp' | 'ArrowDown' | 'ArrowLeft' | 'ArrowRight';
const ARROWS: readonly string[] = ['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight'];

/** 按键方向上离得最近的一条：先比远近，一样远时取对得最齐的。 */
function toward(record: HTMLElement, arrow: Arrow): HTMLElement | undefined {
  const from = recordRow(record).getBoundingClientRect();
  const upright = arrow === 'ArrowUp' || arrow === 'ArrowDown';
  const forward = arrow === 'ArrowDown' || arrow === 'ArrowRight';
  let best: { record: HTMLElement; away: number; off: number } | undefined;
  for (const other of alike(record)) {
    if (other === record) continue;
    const to = recordRow(other).getBoundingClientRect();
    const away = upright
      ? forward ? to.top - from.bottom : from.top - to.bottom
      : forward ? to.left - from.right : from.left - to.right;
    if (away < -1) continue;
    const off = upright
      ? Math.abs(to.left + to.width / 2 - from.left - from.width / 2)
      : Math.abs(to.top + to.height / 2 - from.top - from.height / 2);
    // 左右只在同一排里走。
    if (!upright && off > from.height / 2) continue;
    if (!best || away < best.away - 1 || (away < best.away + 1 && off < best.off)) best = { record: other, away, off };
  }
  return best?.record;
}

/** 在这些控件里方向键有自己的用处。 */
const OWN_ARROWS =
  'input, textarea, select, [contenteditable], [role=dialog], [role=alertdialog], [role=menu], [role=listbox], [role=radiogroup], [role=tablist], [role=slider], [role=combobox], [role=grid]';

/** 按住方向键连着走时，停下来才打开，不把路过的每一条都读一遍。 */
const PASSING = 140;

/**
 * 方向键在记录之间走。详情停在旁边时，走到哪条就打开哪条；没有开着时只移动焦点，按回车再打开。
 * 在已经打开的那条上按回车，焦点进到详情里。
 */
export function useRecordKeys() {
  useEffect(() => {
    let passing: ReturnType<typeof setTimeout> | undefined;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
      const panel = document.querySelector<HTMLElement>('[data-dock-panel]');
      // 有没保存的更改时，不能随手换走。
      if (panel?.hasAttribute('data-workbench-modal')) return;
      // 焦点停在面板本身时，和没有焦点一样，接着列表走。
      const target = event.target instanceof HTMLElement && event.target !== panel ? event.target : document.body;
      const focused = target.closest<HTMLElement>(RECORD);
      if (event.key === 'Enter' && panel && focused?.hasAttribute('aria-current')) {
        event.preventDefault();
        panel.focus({ preventScroll: true });
        return;
      }
      if (!ARROWS.includes(event.key) || target.closest(OWN_ARROWS)) return;
      // 焦点不在列表里时，接着正在看的那条走。
      const record = focused ?? (panel && target === document.body ? openRecord() : null);
      if (!record) return;
      const next = toward(record, event.key as Arrow);
      if (!next) {
        // 走到头了，页面也不要跟着滚。
        if (event.key === 'ArrowUp' || event.key === 'ArrowDown') event.preventDefault();
        return;
      }
      event.preventDefault();
      next.focus({ preventScroll: true });
      recordRow(next).scrollIntoView({ block: 'nearest' });
      clearTimeout(passing);
      if (!panel) return;
      if (event.repeat) passing = setTimeout(() => next.isConnected && next.click(), PASSING);
      else next.click();
    };
    // 面板里的方向键不会冒泡出来，在捕获阶段先看。
    document.addEventListener('keydown', onKeyDown, true);
    return () => {
      clearTimeout(passing);
      document.removeEventListener('keydown', onKeyDown, true);
    };
  }, []);
}
