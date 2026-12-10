import { useSyncExternalStore } from 'react';
import type { ChartConfig } from '@/components/liquid-charts/liquid/core';

export type ThemePaletteId = 'mono' | 'pastel' | 'ocean' | 'sage';

export interface ThemePaletteMeta {
  id: ThemePaletteId;
  name: string;
  subtitle: string;
  swatches: [string, string, string];
}

export const DEFAULT_PALETTE: ThemePaletteId = 'mono';

export const THEME_PALETTES: readonly ThemePaletteMeta[] = [
  {
    id: 'mono',
    name: '黑白极简',
    subtitle: '默认 · Corbel Mono',
    swatches: ['#121212', '#8e8e89', '#e2e2de'],
  },
  {
    id: 'pastel',
    name: '柔彩晴空',
    subtitle: 'Corbel Pastel',
    swatches: ['#2a6f9a', '#a7e1ca', '#f6b4a3'],
  },
  {
    id: 'ocean',
    name: '深海蔚蓝',
    subtitle: 'Corbel Ocean',
    swatches: ['#173f5f', '#9fcbef', '#9fdce0'],
  },
  {
    id: 'sage',
    name: '鼠尾草绿',
    subtitle: 'Corbel Sage',
    swatches: ['#2f6b4f', '#bfe0c4', '#ece2a8'],
  },
] as const;

export function getPaletteMeta(id: ThemePaletteId): ThemePaletteMeta {
  return THEME_PALETTES.find((p) => p.id === id) ?? THEME_PALETTES[0]!;
}

/** 与 Corbel 4 套色板严格对应的 Liquid Charts 浅/深双模式系列色阶（兼顾树图/环形图文字对比度） */
export const CORBEL_LIQUID_PALETTES: Record<
  ThemePaletteId,
  { light: readonly string[]; dark: readonly string[] }
> = {
  mono: {
    light: ['#1f2328', '#4b5563', '#6b7280', '#334155', '#94a3b8'],
    dark: ['#787e8a', '#59606c', '#989fa9', '#484e58', '#68707d'],
  },
  pastel: {
    light: ['#2a6f9a', '#238a73', '#d96b4e', '#c98a1c', '#4c82b8'],
    dark: ['#4a95c8', '#36a68a', '#de7a60', '#d49d35', '#68a8d6'],
  },
  ocean: {
    light: ['#174a6e', '#0f766e', '#2573a8', '#3b8ea5', '#0e5a6d'],
    dark: ['#3b8bc4', '#2ca6a6', '#5ea6db', '#4c99b8', '#78bfd0'],
  },
  sage: {
    light: ['#2b6a4e', '#558b3e', '#c97a42', '#b88b24', '#3f8a74'],
    dark: ['#489b72', '#74ad52', '#d68952', '#cca03b', '#52a38b'],
  },
};

function isThemePaletteId(value: string | null): value is ThemePaletteId {
  return (
    value === 'mono' ||
    value === 'pastel' ||
    value === 'ocean' ||
    value === 'sage'
  );
}

export function readPagePalette(): ThemePaletteId {
  if (typeof document === 'undefined') return DEFAULT_PALETTE;
  const attr = document.documentElement.getAttribute('data-palette');
  return isThemePaletteId(attr) ? attr : DEFAULT_PALETTE;
}

function subscribePalette(onChange: () => void): () => void {
  if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') {
    return () => {};
  }
  const observer = new MutationObserver(onChange);
  observer.observe(document.documentElement, {
    attributes: true,
    attributeFilter: ['data-palette'],
  });
  return () => observer.disconnect();
}

export function useCorbelPalette(): ThemePaletteId {
  return useSyncExternalStore(
    subscribePalette,
    readPagePalette,
    () => DEFAULT_PALETTE,
  );
}

export function buildLiquidChartConfig(
  palette: ThemePaletteId,
  items: readonly { key: string; label: string; colorIndex?: number; translate?: boolean }[],
): ChartConfig {
  const colors = CORBEL_LIQUID_PALETTES[palette] ?? CORBEL_LIQUID_PALETTES.mono;
  const config: ChartConfig = {};
  items.forEach((item, idx) => {
    const slot = (item.colorIndex ?? idx) % colors.light.length;
    config[item.key] = {
      label: item.label,
      translate: item.translate,
      colors: {
        light: [colors.light[slot]!],
        dark: [colors.dark[slot]!],
      },
    };
  });
  return config;
}
