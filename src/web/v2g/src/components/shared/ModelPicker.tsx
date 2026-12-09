import { memo, useMemo } from 'react';
import { Combobox } from '@/components/ui/combobox';
import { BrandAvatar } from './BrandAvatar';
import { api, type MarketplaceModel } from '../../../../api';
import { formatEntityCount } from '../../../../domain/displayText';
import { useI18n } from '../../../../i18n';
import { useDomainResource } from '@/app/domainResources';

export const ModelPicker = memo(function ModelPicker({
  id,
  value,
  onValueChange,
  placeholder = '选择目标模型…',
  className,
  models: suppliedModels,
}: {
  id?: string;
  value: string;
  onValueChange: (id: string) => void;
  placeholder?: string;
  className?: string;
  models?: MarketplaceModel[] | null;
}) {
  const { t } = useI18n();
  const resource = useDomainResource(['models'], (signal) => api.getModelsMarketplace({ scope: 'known' }, { signal }), { enabled: suppliedModels === undefined });
  const models = suppliedModels ?? resource.data?.models ?? [];
  const options = useMemo(
    () =>
      models.map((m) => ({
        value: m.name,
        label: m.name,
        description: formatEntityCount(m.accounts.length, 'account', t),
        icon: <BrandAvatar model={m.name} size={18} />,
      })),
    [models, t],
  );
  return (
    <div id={id} className="min-w-0">
      <Combobox
        translateLabels={false}
        value={value}
        options={options}
        onValueChange={onValueChange}
        aria-label="选择目标模型"
        placeholder={placeholder}
        className={className}
      />
    </div>
  );
});
