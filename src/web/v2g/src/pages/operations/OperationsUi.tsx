import { useState, type ComponentProps, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/overlays';

/** 影响较大的操作，先在对话框里说明后果。 */
export function ConfirmAction({
  title,
  description,
  onConfirm,
  children,
  busy = false,
  destructive = false,
  confirmLabel = '确认执行',
  variant = 'secondary',
}: {
  title: string;
  description: ReactNode;
  onConfirm: () => void | Promise<void>;
  /** 按钮文字，不传时用标题。 */
  children?: ReactNode;
  busy?: boolean;
  /** 会删除或覆盖数据，确认按钮用警示色。 */
  destructive?: boolean;
  confirmLabel?: string;
  variant?: ComponentProps<typeof Button>['variant'];
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant={variant} size="sm" disabled={busy} onClick={() => setOpen(true)}>
        {children ?? title}
      </Button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
          </DialogHeader>
          <DialogBody>
            <p className="text-sm leading-relaxed wrap-anywhere">{description}</p>
          </DialogBody>
          <DialogFooter>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              取消
            </Button>
            <Button
              variant={destructive ? 'destructive' : 'default'}
              disabled={busy}
              onClick={() => {
                setOpen(false);
                void onConfirm();
              }}
            >
              {confirmLabel}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

export function downloadOperationsJson(name: string, value: unknown) {
  const url = URL.createObjectURL(
    new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }),
  );
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = `${name}.json`;
  anchor.click();
  URL.revokeObjectURL(url);
}
