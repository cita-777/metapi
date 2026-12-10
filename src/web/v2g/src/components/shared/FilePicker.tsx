import { useRef, type ComponentProps, type ReactNode, type RefObject } from 'react';
import { Button } from '@/components/ui/button';
import { useI18n } from '../../../../i18n';

/** 只拥有文件对话框触发和外观；读取、校验、清除和附件列表仍由调用方拥有。 */
export function FilePicker({ label, inputRef, children, ...props }: Omit<ComponentProps<'input'>, 'type' | 'className' | 'ref' | 'children'> & {
  label: string;
  inputRef?: RefObject<HTMLInputElement | null>;
  children?: ReactNode;
}) {
  const localRef = useRef<HTMLInputElement>(null);
  const ref = inputRef ?? localRef;
  const { t } = useI18n();
  return <div className="flex min-w-0 flex-wrap items-center gap-3">
    <Button size="sm" variant="secondary" disabled={props.disabled} onClick={() => ref.current?.click()}>{t(label)}</Button>
    <input {...props} ref={ref} type="file" hidden tabIndex={-1} aria-label={t(label)} />
    {children}
  </div>;
}
