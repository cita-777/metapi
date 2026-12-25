import { getAllBrands, normalizeBrandIconKey, type BrandInfo } from '../../../../components/brandRegistry';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { Monogram } from '@/components/shared/Monogram';
import type { RouteItem } from './routePresentation';

/** displayIcon 的取值与 1.x 相同：品牌图标带前缀，不显示用固定值，其他内容当作文字。 */
const BRAND_PREFIX = 'brand:';
export const NO_ICON = '__route_icon_none__';

export const brandIconValue = (brand: BrandInfo) => `${BRAND_PREFIX}${brand.icon}`;

function brandOf(value: string): BrandInfo | null {
  if (!value.startsWith(BRAND_PREFIX)) return null;
  const icon = normalizeBrandIconKey(value.slice(BRAND_PREFIX.length));
  return getAllBrands().find((brand) => normalizeBrandIconKey(brand.icon) === icon) ?? null;
}

/** 路由的图标：设置过就用设置的，否则按模型名识别。 */
export function RouteAvatar({
  route,
  size,
  onInk,
}: {
  route: Pick<RouteItem, 'displayIcon' | 'modelId' | 'name'>;
  size: number;
  onInk?: boolean;
}) {
  const icon = route.displayIcon?.trim() ?? '';
  if (icon === NO_ICON) return <span aria-hidden="true" style={{ width: size, height: size }} className="shrink-0" />;
  if (!icon) return <BrandAvatar model={route.modelId || route.name} size={size} onInk={onInk} />;
  const brand = brandOf(icon);
  return brand ? <BrandAvatar brand={brand} size={size} onInk={onInk} /> : <Monogram name={icon} size={size} />;
}
