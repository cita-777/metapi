"use client"

import { useCallback, useEffect, useState } from "react"
import { Tabs as TabsPrimitive } from "@animate-ui/react/primitives/base-ui/tabs"
import { cva, type VariantProps } from "class-variance-authority"
import { cn } from "@/lib/utils"

function Tabs({
  className,
  orientation = "horizontal",
  ...props
}: TabsPrimitive.Root.Props) {
  return (
    <TabsPrimitive.Root
      data-slot="tabs"
      data-orientation={orientation}
      orientation={orientation}
      className={cn(
        "group/tabs flex min-w-0 max-w-full gap-2 data-horizontal:flex-col",
        className
      )}
      {...props}
    />
  )
}

const tabsListVariants = cva(
  "group/tabs-list inline-flex h-10 w-fit max-w-full shrink-0 flex-nowrap items-center justify-start overflow-x-auto rounded-full p-1 text-muted-foreground data-vertical:h-fit data-vertical:flex-col data-[variant=line]:rounded-none [scrollbar-width:none] [&::-webkit-scrollbar]:hidden",
  {
    variants: {
      variant: {
        default: "bg-muted",
        line: "gap-1 bg-transparent",
        // 页面左侧的竖向导航，选中项只加一层浅底。
        rail: "gap-0.5 rounded-none bg-transparent p-0",
      },
    },
    defaultVariants: {
      variant: "default",
    },
  }
)

// 只移动标签栏自身，避免切换语言或受控值时把下方内容滚回页首。
function revealTab(list: HTMLDivElement, tab: HTMLElement | null) {
  if (!tab || list.getAttribute("aria-orientation") === "vertical") return
  const bounds = list.getBoundingClientRect()
  const target = tab.getBoundingClientRect()
  const padding = 4
  if (target.left < bounds.left + padding) {
    list.scrollLeft += target.left - bounds.left - padding
  } else if (target.right > bounds.right - padding) {
    list.scrollLeft += target.right - bounds.right + padding
  }
}

function TabsList({
  className,
  variant = "default",
  ref,
  onFocusCapture,
  ...props
}: TabsPrimitive.List.Props & VariantProps<typeof tabsListVariants>) {
  const [list, setList] = useState<HTMLDivElement | null>(null)
  const listRef = useCallback((node: HTMLDivElement | null) => {
    setList(node)
    if (typeof ref === "function") return ref(node)
    if (ref) ref.current = node
  }, [ref])

  useEffect(() => {
    if (!list) return
    const revealSelected = () => revealTab(list, list.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]'))
    revealSelected()
    let frame = 0
    const scheduleReveal = () => {
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(revealSelected)
    }
    // Base UI 拥有选择状态；同时覆盖外部受控更新、DOM 翻译与视口变窄。
    // 等布局完成再测量，避免面板切换时页面滚动条占宽变化留下半个标签。
    const mutations = new MutationObserver(scheduleReveal)
    mutations.observe(list, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["aria-selected"] })
    const resize = new ResizeObserver(scheduleReveal)
    resize.observe(list)
    return () => { cancelAnimationFrame(frame); mutations.disconnect(); resize.disconnect() }
  }, [list])

  return (
    <TabsPrimitive.List
      activateOnFocus
      {...props}
      ref={listRef}
      data-slot="tabs-list"
      data-variant={variant}
      className={cn(tabsListVariants({ variant }), className)}
      onFocusCapture={(event) => {
        onFocusCapture?.(event)
        if (event.target instanceof HTMLElement) revealTab(event.currentTarget, event.target.closest<HTMLElement>('[role="tab"]'))
      }}
    />
  )
}

function TabsTrigger({ className, ...props }: TabsPrimitive.Tab.Props) {
  return (
    <TabsPrimitive.Tab
      data-slot="tabs-trigger"
      className={cn(
        "relative inline-flex h-[calc(100%-1px)] min-w-max flex-1 cursor-pointer items-center justify-center gap-1.5 rounded-full border border-transparent px-4 py-1 text-control font-semibold whitespace-nowrap text-foreground/65 transition-all group-data-vertical/tabs:w-full group-data-vertical/tabs:justify-start hover:text-foreground focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/40 focus-visible:outline-1 focus-visible:outline-ring disabled:pointer-events-none disabled:opacity-50 has-data-[icon=inline-end]:pr-2 has-data-[icon=inline-start]:pl-2 aria-disabled:pointer-events-none aria-disabled:opacity-50 dark:text-muted-foreground dark:hover:text-foreground group-data-[variant=default]/tabs-list:data-active:shadow-sm group-data-[variant=line]/tabs-list:data-active:shadow-none [&_svg]:pointer-events-none [&_svg]:shrink-0 [&_svg:not([class*='size-'])]:size-4",
        "group-data-[variant=line]/tabs-list:bg-transparent group-data-[variant=line]/tabs-list:data-active:bg-transparent dark:group-data-[variant=line]/tabs-list:data-active:border-transparent dark:group-data-[variant=line]/tabs-list:data-active:bg-transparent",
        "data-active:bg-card data-active:text-foreground dark:data-active:border-input dark:data-active:bg-input/50 dark:data-active:text-foreground",
        "group-data-[variant=rail]/tabs-list:h-11 group-data-[variant=rail]/tabs-list:flex-none group-data-[variant=rail]/tabs-list:gap-3 group-data-[variant=rail]/tabs-list:rounded-control group-data-[variant=rail]/tabs-list:px-3.5 group-data-[variant=rail]/tabs-list:hover:bg-[var(--cb-surface-2)] group-data-[variant=rail]/tabs-list:data-active:bg-[var(--cb-well)] dark:group-data-[variant=rail]/tabs-list:data-active:border-transparent dark:group-data-[variant=rail]/tabs-list:data-active:bg-[var(--cb-well)]",
        "after:absolute after:bg-foreground after:opacity-0 after:transition-opacity group-data-horizontal/tabs:after:inset-x-0 group-data-horizontal/tabs:after:bottom-[-3px] group-data-horizontal/tabs:after:h-0.5 group-data-vertical/tabs:after:inset-y-0 group-data-vertical/tabs:after:-right-1 group-data-vertical/tabs:after:w-0.5 group-data-[variant=line]/tabs-list:data-active:after:opacity-100",
        className
      )}
      {...props}
    />
  )
}

function TabsContent({ className, ...props }: TabsPrimitive.Panel.Props) {
  return (
    <TabsPrimitive.Panel
      data-slot="tabs-content"
      className={cn("flex-1 text-sm outline-none", className)}
      {...props}
    />
  )
}

export { Tabs, TabsList, TabsTrigger, TabsContent, tabsListVariants }
