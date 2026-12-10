import { formatUsd } from '../../../domain/displayFormat';
import { getBrand, type BrandInfo } from '../../../components/brandRegistry';

export function cleanModelToken(raw: string): string {
  if (!raw.startsWith('re:')) return raw;
  return raw
    .slice(3)
    .replace(/^\(\?:[^)]+\)/, '')
    .replace(/[^a-zA-Z0-9._/-]+/g, ' ')
    .trim();
}

export function resolveBrand(modelId: string): BrandInfo | null {
  return getBrand(modelId) ?? getBrand(cleanModelToken(modelId));
}

export function brandKeyOf(modelId: string): string {
  return resolveBrand(modelId)?.name ?? '__other__';
}

export interface FacetOption {
  key: string;
  label: string;
  translate?: boolean;
  count: number;
  brand?: BrandInfo | null;
  siteAccent?: string;
}

const SITE_PALETTE = [
  '#157f61',
  '#1f7a8c',
  '#3a7d44',
  '#9a6209',
  '#b34d1a',
  '#2b6cb0',
  '#5c7c2c',
  '#0f766e',
  '#9c4221',
  '#3f6b7a',
];

export function siteColor(name: string): string {
  let h = 0;
  for (let i = 0; i < name.length; i += 1) {
    h = (h * 31 + name.charCodeAt(i)) | 0;
  }
  return SITE_PALETTE[Math.abs(h) % SITE_PALETTE.length] ?? SITE_PALETTE[0] ?? '#157f61';
}

export function siteMonogram(name: string): string {
  const recovered = name.match(/^Recovered site\s*(\d+)/i);
  if (recovered) return `S${recovered[1]}`;
  const cleaned = name.replace(/^https?:\/\//, '').trim();
  const parts = cleaned.split(/[\s._/-]+/).filter(Boolean);
  if (parts.length >= 2) return (`${parts[0]?.[0] ?? ''}${parts[1]?.[0] ?? ''}`).toUpperCase();
  return cleaned.slice(0, 2).toUpperCase();
}

export function buildBrandFacets(modelIds: string[]): FacetOption[] {
  const map = new Map<string, FacetOption>();
  let other = 0;
  for (const id of modelIds) {
    const brand = resolveBrand(id);
    if (!brand) {
      other += 1;
      continue;
    }
    const existing = map.get(brand.name);
    if (existing) {
      existing.count += 1;
      continue;
    }
    map.set(brand.name, {
        key: brand.name,
        label: brand.name,
        count: 1,
        brand,
      });
  }
  const sorted = [...map.values()].sort((a, b) => b.count - a.count);
  if (other > 0) {
    sorted.push({ key: '__other__', label: '其他', count: other });
  }
  return sorted;
}

export { formatUsd as formatMoney } from '../../../domain/displayFormat';

export function formatPrice(value: number | null | undefined): string {
  if (value === null || value === undefined) return '未记录';
  return formatUsd(value);
}
