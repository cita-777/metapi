import { clsx, type ClassValue } from 'clsx';
import { extendTailwindMerge } from 'tailwind-merge';
// 自定义 text-* 是字号，不能被当成颜色吞掉 text-primary-foreground 等语义颜色；自定义圆角同理。
const twMerge = extendTailwindMerge({
  extend: {
    classGroups: {
      'font-size': [{ text: ['control', 'title'] }],
      rounded: [{ rounded: ['control'] }],
    },
  },
});

export function cn(...values: ClassValue[]) { return twMerge(clsx(values)); }
