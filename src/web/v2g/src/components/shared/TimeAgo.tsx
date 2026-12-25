import { useI18n } from '../../../../i18n';
import { formatDateTimeLocal, formatRelativeTime } from '../../../../domain/displayFormat';

/** 相对时间，完整时间放在 title。 */
export function TimeAgo({ value, label, className }: { value: string; label?: string; className?: string }) {
  const { language, t } = useI18n();
  const full = formatDateTimeLocal(value);
  return (
    <time title={label ? `${t(label)} ${full}` : full} translate="no" className={className}>
      {formatRelativeTime(value, language)}
    </time>
  );
}
