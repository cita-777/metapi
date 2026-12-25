import { memo, useMemo } from 'react';
import { Combobox } from '@/components/ui/combobox';
import { BrandAvatar } from './BrandAvatar';
import { api, type MarketplaceModel } from '../../../../api';
import { useI18n } from '../../../../i18n';
import { useDomainResource } from '@/app/domainResources';

export const ModelPicker = memo(function ModelPicker({
  id,
  value,
  onValueChange,
  placeholder = '选择目标模型…',
  className,
  popupClassName,
  models: suppliedModels,
  aliases,
  disabled,
  allowCustom,
  onInk,
  display,
  'aria-invalid': invalid,
  'aria-describedby': describedBy,
}: {
  id?: string;
  value: string;
  onValueChange: (id: string) => void;
  placeholder?: string;
  className?: string;
  popupClassName?: string;
  models?: MarketplaceModel[] | null;
  /** 除模型名外也能请求的名称，例如路由别名。 */
  aliases?: readonly string[];
  disabled?: boolean;
  /** 可以输入列表里没有的模型名。 */
  allowCustom?: boolean;
  /** 放在墨色面板上。 */
  onInk?: boolean;
  /** 位置窄时代替当前值显示的短名称。 */
  display?: string;
  'aria-invalid'?: boolean;
  'aria-describedby'?: string;
}) {
  const { t } = useI18n();
  const resource = useDomainResource(['models'], (signal) => api.getModelsMarketplace({ scope: 'known' }, { signal }), { enabled: suppliedModels === undefined });
  const models = suppliedModels ?? resource.data?.models ?? [];
  const options = useMemo(() => {
    const listed = models.map((m) => ({
      value: m.name,
      label: m.name,
      icon: <BrandAvatar model={m.name} size={18} />,
    }));
    const names = new Set(models.map((m) => m.name));
    // 当前值不在列表里时也要显示出来，不能让已经填好的模型看起来像没有选。
    const extra = [...new Set([...(aliases ?? []), value])].filter((name) => name && !names.has(name));
    return [
      ...extra.map((name) => ({
        value: name,
        label: name,
        description: t(aliases?.includes(name) ? '路由别名' : '不在当前模型列表中'),
        icon: <BrandAvatar model={name} size={18} />,
      })),
      ...listed,
    ];
  }, [models, aliases, value, t]);
  return (
    <div id={id} className="min-w-0">
      <Combobox
        translateLabels={false}
        disabled={disabled}
        customHint={allowCustom ? '使用输入的名称' : undefined}
        value={value}
        options={options}
        onValueChange={onValueChange}
        aria-label="选择目标模型"
        aria-invalid={invalid}
        aria-describedby={describedBy}
        placeholder={placeholder}
        start={value && <BrandAvatar model={value} size={18} onInk={onInk} />}
        display={display}
        className={className}
        popupClassName={popupClassName}
      />
    </div>
  );
});
