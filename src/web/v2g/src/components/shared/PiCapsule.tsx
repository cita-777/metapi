import { useId, type ReactNode } from 'react';
import { ArrowRight, LoaderCircle } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { cn } from '@/lib/utils';
import { ErrorText } from './ErrorText';
import type { PiState } from './PiMascot';
import { PiPerch } from './PiPerch';

const PI_SIZE = 172;

/** 墨色胶囊，π 坐在上沿。登录、监控登录和关于页共用，放在页面正中间。 */
export function PiCapsule({
  state = 'idle',
  className,
  below,
  children,
}: {
  state?: PiState;
  className?: string;
  /** 胶囊下方的报错、说明和链接。固定留出高度，内容多了胶囊也不会上下跳。 */
  below?: ReactNode;
  children: ReactNode;
}) {
  return (
    // 上方留出 π 的位置，整体才会按看得见的部分居中。
    <div style={{ paddingTop: PI_SIZE * 0.86 }} className="flex w-full max-w-lg flex-col">
      <div className="relative">
        <PiPerch state={state} size={PI_SIZE} className="left-1/2 -translate-x-1/2" />
        <div
          className={cn(
            'cb-ocean cb-ink cb-lifted flex min-h-17 min-w-0 items-center gap-2 rounded-full! p-2',
            className,
          )}
        >
          {children}
        </div>
      </div>
      <div className="flex min-h-24 flex-col items-center gap-2 px-4 pt-4 text-center text-sm">{below}</div>
    </div>
  );
}

/** 往胶囊里粘贴一把钥匙，按右侧的圆形按钮提交。 */
export function SecretCapsule({
  id,
  name,
  label,
  placeholder,
  autoComplete = 'off',
  autoFocus,
  value,
  onChange,
  onSubmit,
  submitLabel,
  busyLabel,
  busy,
  editableWhileBusy = false,
  error,
  children,
}: {
  id?: string;
  name?: string;
  label: string;
  placeholder: string;
  autoComplete?: string;
  autoFocus?: boolean;
  value: string;
  onChange: (value: string) => void;
  onSubmit: () => void;
  submitLabel: string;
  busyLabel: string;
  busy: boolean;
  /** 提交期间也能改内容，由调用方取消上一次提交。 */
  editableWhileBusy?: boolean;
  error?: string | Error | null;
  /** 胶囊下方的说明和链接，排在报错后面。 */
  children?: ReactNode;
}) {
  const generated = useId();
  const inputId = id ?? generated;
  const errorId = `${generated}-error`;
  return (
    <form
      className="flex w-full justify-center"
      onSubmit={(event) => {
        event.preventDefault();
        if (value.trim() && !busy) onSubmit();
      }}
    >
      <PiCapsule
        state={busy ? 'working' : error ? 'error' : 'idle'}
        below={
          <>
            {error && (
              <p id={errorId} role="alert" className="max-w-full font-medium break-words text-[var(--cb-down)]">
                <ErrorText error={error} expandable />
              </p>
            )}
            {children}
          </>
        }
      >
        <label htmlFor={inputId} className="sr-only">
          {label}
        </label>
        <Input
          id={inputId}
          name={name}
          type="password"
          autoComplete={autoComplete}
          autoFocus={autoFocus}
          placeholder={placeholder}
          value={value}
          disabled={busy && !editableWhileBusy}
          onChange={(event) => onChange(event.target.value)}
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? errorId : undefined}
          className="h-13 flex-1 rounded-full border-0 bg-transparent px-5 text-base! hover:bg-transparent focus-visible:bg-transparent focus-visible:ring-0 aria-invalid:ring-0"
        />
        <Button
          type="submit"
          size="icon"
          className="size-13"
          aria-label={busy ? busyLabel : submitLabel}
          title={submitLabel}
          aria-busy={busy || undefined}
          disabled={busy || !value.trim()}
        >
          {busy ? (
            <LoaderCircle className="size-5 animate-spin" />
          ) : (
            <ArrowRight className="size-5" strokeWidth={2.25} />
          )}
        </Button>
      </PiCapsule>
    </form>
  );
}
