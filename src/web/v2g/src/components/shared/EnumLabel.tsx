import { useI18n } from '../../../../i18n';
import { enumLabelText, resolveEnumLabel, resolveLogStatusLabel, resolveProviderLabel, type EnumKind } from '../../../../domain/enumLabels';
import { Badge } from '@/components/ui/primitives';

export function EnumLabel({ kind, value }: { kind: EnumKind; value: string | null | undefined }) {
  const { t } = useI18n();
  return <span translate="no">{enumLabelText(resolveEnumLabel(kind, value), t)}</span>;
}

export function LogStatusBadge({ status, terminationReason }: { status: string | null | undefined; terminationReason?: string | null }) {
  const { t } = useI18n();
  const label = resolveLogStatusLabel(status, terminationReason);
  return <Badge variant={label.tone} translate="no">{enumLabelText(label, t)}</Badge>;
}

export function ProviderLabel({ value }: { value: string | null | undefined }) {
  const { t } = useI18n();
  return <span translate="no">{enumLabelText(resolveProviderLabel(value), t)}</span>;
}
