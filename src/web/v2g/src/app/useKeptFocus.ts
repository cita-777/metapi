import { useEffect } from 'react';

const ROW = 'li, article';

/** 一个控件所在的行，从里到外，例如连接在站点卡片里。 */
interface Row {
  row: Element;
  list: Element | null;
  index: number;
}

function rowsAround(element: Element): Row[] {
  const rows: Row[] = [];
  for (let row = element.closest(ROW); row; row = row.parentElement?.closest(ROW) ?? null) {
    const list = row.parentElement;
    rows.push({ row, list, index: list ? [...list.children].indexOf(row) : 0 });
  }
  return rows;
}

/** 焦点放在整行上。它不是按钮，连着按回车也不会误点到别的，再按 Tab 就到这一行里的按钮。 */
function focusRow(row: HTMLElement) {
  row.tabIndex = -1;
  row.addEventListener('blur', () => row.removeAttribute('tabindex'), { once: true });
  row.focus({ preventScroll: true });
}

/**
 * 键盘操作时焦点不会掉回页面开头。
 * 正在用的按钮收走了，焦点交给它那一行；整行都没了，交给顶上来的那一行；按钮只是暂时不能用，恢复以后接着用。
 */
export function useKeptFocus() {
  useEffect(() => {
    let held: { element: HTMLElement; rows: Row[]; waiting?: boolean } | undefined;

    const settle = () => {
      if (!held) return;
      const { element, rows } = held;
      const now = document.activeElement;
      if (now === element) return;
      // 整页和弹层的外框不算别处，焦点没有着落时才会到那里。
      const adrift = !now || now === document.body || rows.some(({ list }) => list && now.contains(list));
      if (!adrift) held = undefined;
      else if (element.isConnected) {
        if (element.matches(':disabled')) held.waiting = true;
        else if (held.waiting) element.focus({ preventScroll: true });
        else held = undefined;
      } else {
        held = undefined;
        for (const { row, list, index } of rows) {
          const next = row.isConnected ? row : list?.isConnected && list.children[Math.min(index, list.children.length - 1)];
          if (next instanceof HTMLElement) {
            focusRow(next);
            return;
          }
        }
      }
    };
    const onFocusIn = ({ target }: FocusEvent) => {
      if (!(target instanceof HTMLElement)) return;
      if (held && !held.element.isConnected && held.rows.some(({ list }) => list && target.contains(list))) settle();
      else held = { element: target, rows: rowsAround(target) };
    };
    // 收走按钮和点空白处都会失去焦点，等这一轮更新完再看是哪一种。
    const onFocusOut = () => queueMicrotask(settle);
    const observer = new MutationObserver(settle);
    observer.observe(document.body, { subtree: true, childList: true, attributes: true, attributeFilter: ['disabled'] });
    document.addEventListener('focusin', onFocusIn);
    document.addEventListener('focusout', onFocusOut);
    return () => {
      observer.disconnect();
      document.removeEventListener('focusin', onFocusIn);
      document.removeEventListener('focusout', onFocusOut);
    };
  }, []);
}
