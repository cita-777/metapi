import { useI18n } from '../../../../i18n';
import { enumLabelText, resolveEnumLabel, resolveProviderLabel, type EnumKind } from '../../../../domain/enumLabels';

export function EnumLabel({ kind, value }: { kind: EnumKind; value: string | null | undefined }) {
  const { t } = useI18n();
  return <span translate="no">{enumLabelText(resolveEnumLabel(kind, value), t)}</span>;
}

export function ProviderLabel({ value }: { value: string | null | undefined }) {
  const { t } = useI18n();
  return <span translate="no">{enumLabelText(resolveProviderLabel(value), t)}</span>;
}
