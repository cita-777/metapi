import { useMemo, useState } from 'react';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { LampBoard, LampPanel, type LampItem } from '@/components/shared/Lamps';
import type { FacetOption } from '@/lib/modelPresentation';

/** 品牌太少时列表本身就能看完。 */
const MIN_BRANDS = 5;
/** 模型少的品牌不占灯柱，在筛选里仍然能选。 */
const MAX_BRANDS = 20;

type BrandOption = FacetOption & { count: number };

interface BrandLamp extends LampItem {
  option: BrandOption;
}

/** 模型总览：一根灯柱是一个品牌，越高模型越多；点一下只看这个品牌。 */
export function BrandPanel({
  brands,
  usable,
  total,
  value,
  onChange,
}: {
  brands: readonly BrandOption[];
  usable: number;
  total: number;
  value: string | null;
  onChange: (brand: string | null) => void;
}) {
  const [hovered, setHovered] = useState<BrandLamp | null>(null);
  const lamps = useMemo<BrandLamp[]>(() => {
    const shown = brands.filter((option) => option.brand).slice(0, MAX_BRANDS);
    const peak = Math.sqrt(shown[0]?.count ?? 1);
    return shown.map((option) => ({
      id: option.key,
      name: option.label,
      state: 'on',
      status: `${option.count} 个模型`,
      // 头部品牌比尾部多上百倍，开方后尾部的差别才看得出来。
      level: Math.sqrt(option.count) / peak,
      option,
    }));
  }, [brands]);
  if (lamps.length < MIN_BRANDS) return null;
  const active = hovered ?? lamps.find((lamp) => lamp.id === value);
  return (
    <LampPanel
      label="模型总览"
      className="@2xl/panel:h-48"
      title={active ? <span translate="no" className="truncate">{active.name}</span> : '可用模型'}
      value={
        <>
          {active ? active.option.count : usable}
          <span className="cb-faint font-normal"> / {total}</span>
        </>
      }
    >
      <LampBoard
        label="按品牌筛选"
        items={lamps}
        selected={value}
        onActive={setHovered}
        onOpen={(lamp) => onChange(lamp.id === value ? null : lamp.id)}
        foot={(lamp) => <BrandAvatar brand={lamp.option.brand} size={20} onInk className="brightness-0 invert" />}
        className="h-44 @2xl/panel:h-auto"
      />
    </LampPanel>
  );
}
