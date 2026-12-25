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
  /** 服务器分页的列表不知道每一项的数量，不传。 */
  count?: number;
  brand?: BrandInfo | null;
}

export function buildBrandFacets(modelIds: string[]): (FacetOption & { count: number })[] {
  const map = new Map<string, FacetOption & { count: number }>();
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

export function formatPrice(value: number | null | undefined): string {
  if (value === null || value === undefined) return '未记录';
  return formatUsd(value);
}
