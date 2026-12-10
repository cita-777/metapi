import { useEffect, useState } from 'react';
import { useThemeMode } from '@/hooks/useThemeMode';
import {
  avatarLetters,
  getBrandIconUrl,
  normalizeBrandIconKey,
  type BrandInfo,
} from '../../../../components/brandRegistry';
import { resolveBrand, siteColor } from '@/lib/modelPresentation';
import { cn } from '@/lib/utils';

const ICON_VERSION = '1.83.0';
const ICON_CDN_DARK = `https://registry.npmmirror.com/@lobehub/icons-static-png/${ICON_VERSION}/files/dark`;
const ICON_CDN_LIGHT = `https://registry.npmmirror.com/@lobehub/icons-static-png/${ICON_VERSION}/files/light`;

export function BrandAvatar({
  model,
  brand,
  size = 20,
  framed = false,
  className,
}: {
  model?: string;
  brand?: BrandInfo | null;
  size?: number;
  framed?: boolean;
  className?: string;
}) {
  const isDark = useThemeMode();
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

  const fallbackLabel = (resolved?.name ?? model ?? '?').trim();
  const fallbackDim = framed ? Math.round(size * 0.68) : size;
  const fallbackText =
    fallbackDim <= 16
      ? avatarLetters(fallbackLabel).slice(0, 1)
      : avatarLetters(fallbackLabel);

  const inner = url ? (
    <img
      src={url}
      alt={resolved?.name ?? model ?? '品牌图标'}
      width={framed ? Math.round(size * 0.64) : size}
      height={framed ? Math.round(size * 0.64) : size}
      loading="lazy"
      onError={() => setFailed(true)}
      className="object-contain"
    />
  ) : (
    <span
      aria-hidden="true"
      style={{
        backgroundColor: siteColor(fallbackLabel),
        width: fallbackDim,
        height: fallbackDim,
        fontSize: Math.max(8, Math.round(fallbackDim * 0.48)),
      }}
      className="inline-flex shrink-0 items-center justify-center overflow-hidden rounded-md leading-none font-semibold text-white select-none"
    >
      {fallbackText}
    </span>
  );

  if (!framed) {
    return (
      <span
        style={{ width: size, height: size }}
        className={cn(
          'inline-flex shrink-0 items-center justify-center',
          className,
        )}
      >
        {inner}
      </span>
    );
  }

  return (
    <span
      style={{ width: size, height: size }}
      className={cn(
        'inline-flex shrink-0 items-center justify-center rounded-xl border border-[var(--cb-line)] bg-[var(--cb-well)]',
        className,
      )}
    >
      {inner}
    </span>
  );
}
