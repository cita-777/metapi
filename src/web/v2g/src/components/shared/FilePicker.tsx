import { useRef, useState, type ComponentProps, type ReactNode, type RefObject } from 'react';
import { FileUp } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { useI18n } from '../../../../i18n';

/** 只拥有文件对话框触发和外观；读取、校验、清除和附件列表仍由调用方拥有。 */
export function FilePicker({ label, icon, inputRef, children, ...props }: Omit<ComponentProps<'input'>, 'type' | 'className' | 'ref' | 'children'> & {
  label: string;
  /** 位置不够时只显示图标，名称放进提示。 */
  icon?: ReactNode;
  inputRef?: RefObject<HTMLInputElement | null>;
  children?: ReactNode;
}) {
  const localRef = useRef<HTMLInputElement>(null);
  const ref = inputRef ?? localRef;
  const { t } = useI18n();
  return <div className="flex min-w-0 flex-wrap items-center gap-3">
    {icon
      ? <Button size="icon-sm" variant="ghost" title={t(label)} aria-label={t(label)} disabled={props.disabled} onClick={() => ref.current?.click()}>{icon}</Button>
      : <Button size="sm" variant="secondary" disabled={props.disabled} onClick={() => ref.current?.click()}>{t(label)}</Button>}
    <input {...props} ref={ref} type="file" hidden tabIndex={-1} aria-label={t(label)} />
    {children}
  </div>;
}

/** 空着的文件插槽：点击选择，或者把文件拖进来。 */
export function FileDrop({
  label,
  hint,
  accept,
  disabled = false,
  onFile,
  className,
}: {
  label: string;
  hint?: string;
  accept?: string;
  disabled?: boolean;
  onFile: (file: File) => void;
  className?: string;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  return (
    <>
      <button
        type="button"
        disabled={disabled}
        onClick={() => input.current?.click()}
        onDragOver={(event) => {
          event.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(event) => {
          event.preventDefault();
          setOver(false);
          const file = event.dataTransfer.files[0];
          if (file) onFile(file);
        }}
        className={cn(
          'cb-socket flex w-full cursor-pointer flex-col items-center justify-center gap-1 rounded-[18px]! p-6 text-center text-(--cb-muted) outline-none focus-visible:ring-3 focus-visible:ring-ring/40 disabled:pointer-events-none disabled:opacity-50',
          over && 'cb-well border-current text-(--cb-text)',
          className,
        )}
      >
        <FileUp aria-hidden="true" className="mb-2 size-7" strokeWidth={1.5} />
        <span className="text-control font-semibold">{label}</span>
        {hint && <span className="cb-faint text-xs">{hint}</span>}
      </button>
      <input
        ref={input}
        type="file"
        hidden
        tabIndex={-1}
        aria-label={label}
        accept={accept}
        onChange={(event) => {
          const file = event.target.files?.[0];
          // 清空后，再次选择同一个文件也会触发。
          event.target.value = '';
          if (file) onFile(file);
        }}
      />
    </>
  );
}
