import { useEffect, useState } from 'react';
import { useThemeMode } from '@/hooks/useThemeMode';
import {
  getBrandIconUrl,
  normalizeBrandIconKey,
  type BrandInfo,
} from '../../../../components/brandRegistry';
import { resolveBrand } from '@/lib/modelPresentation';
import { cn } from '@/lib/utils';
import { Monogram } from './Monogram';

const ICON_VERSION = '1.83.0';
const ICON_CDN_DARK = `https://registry.npmmirror.com/@lobehub/icons-static-png/${ICON_VERSION}/files/dark`;
const ICON_CDN_LIGHT = `https://registry.npmmirror.com/@lobehub/icons-static-png/${ICON_VERSION}/files/light`;

/** 品牌图标，只有图标本身，不垫底框。没有收录的品牌，或者图标加载失败时写字标。 */
export function BrandAvatar({
  model,
  brand,
  size = 20,
  onInk = false,
  className,
}: {
  model?: string;
  brand?: BrandInfo | null;
  size?: number;
  /** 放在墨色面板上，浅色模式下也要用深底的图标。 */
  onInk?: boolean;
  className?: string;
}) {
  const isDark = useThemeMode() || onInk;
  const resolved = brand ?? (model ? resolveBrand(model) : null);
  const iconKey = normalizeBrandIconKey(resolved?.icon);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    setFailed(false);
  }, [iconKey, isDark]);

  const url =
    iconKey && !failed
      ? getBrandIconUrl(iconKey, isDark ? ICON_CDN_DARK : ICON_CDN_LIGHT)
      : null;
  const label = (resolved?.name ?? model ?? '?').trim();
  if (!url) return <Monogram name={label} size={size} className={className} />;
  return (
    <img
      src={url}
      alt={label}
      width={size}
      height={size}
      loading="lazy"
      onError={() => setFailed(true)}
      style={{ width: size, height: size }}
      className={cn('shrink-0 object-contain', className)}
    />
  );
}
