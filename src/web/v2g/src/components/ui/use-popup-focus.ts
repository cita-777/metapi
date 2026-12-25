import * as React from "react"

/** 弹层打开时焦点放在面板上，不落到第一个按钮；字段自己写了 autoFocus 时不抢。 */
export function usePopupFocus() {
  const ref = React.useRef<HTMLDivElement>(null)
  const initialFocus = React.useCallback(
    () => (ref.current?.contains(document.activeElement) ? false : ref.current),
    [],
  )
  return { ref, initialFocus }
}
