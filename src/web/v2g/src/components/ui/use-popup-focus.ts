import * as React from "react"

/**
 * 弹层打开时焦点放在面板上，不落到第一个按钮；字段自己写了 autoFocus 时不抢。
 * 停在列表旁边的，焦点留在刚打开的那一条上，接着按上下键就能换。
 */
export function usePopupFocus(docked = false) {
  const ref = React.useRef<HTMLDivElement>(null)
  const initialFocus = React.useCallback(() => {
    const now = document.activeElement
    if (ref.current?.contains(now) || (docked && now?.closest("[data-record]"))) return false
    return ref.current
  }, [docked])
  return { ref, initialFocus }
}
