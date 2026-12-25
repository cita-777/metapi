import { useState, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Ellipsis } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/overlays';

export interface RowAction {
  label: string;
  icon?: ReactNode;
  /** 站内链接。与 onSelect 二选一。 */
  to?: string;
  onSelect?: () => void;
  disabled?: boolean;
  /** 不便撤销的操作：先弹出确认，排在最后并用红色显示。 */
  confirm?: { title: ReactNode; description: ReactNode; confirmLabel: string };
}

/** 列表行和卡片上的“更多”菜单。 */
export function RowMenu({
  name,
  items,
  className,
}: {
  /** 这一行的名称，用于读屏。 */
  name: string;
  items: RowAction[];
  className?: string;
}) {
  const [confirming, setConfirming] = useState<RowAction | null>(null);
  const plain = items.filter((item) => !item.confirm);
  const risky = items.filter((item) => item.confirm);
  if (items.length === 0) return null;
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="ghost"
            size="icon-xs"
            aria-label={`更多操作 ${name}`}
            className={className}
          >
            <Ellipsis className="size-4" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {plain.map((item) =>
            item.to ? (
              <DropdownMenuItem key={item.label} disabled={item.disabled} render={<Link to={item.to} />}>
                {item.icon}
                {item.label}
              </DropdownMenuItem>
            ) : (
              <DropdownMenuItem key={item.label} disabled={item.disabled} onSelect={item.onSelect}>
                {item.icon}
                {item.label}
              </DropdownMenuItem>
            ),
          )}
          {plain.length > 0 && risky.length > 0 && <DropdownMenuSeparator />}
          {risky.map((item) => (
            <DropdownMenuItem
              key={item.label}
              variant="destructive"
              disabled={item.disabled}
              onSelect={() => setConfirming(item)}
            >
              {item.icon}
              {item.label}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      {confirming?.confirm && (
        <AlertDialog open onOpenChange={(open) => !open && setConfirming(null)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{confirming.confirm.title}</AlertDialogTitle>
              <AlertDialogDescription>{confirming.confirm.description}</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction onClick={confirming.onSelect}>
                {confirming.confirm.confirmLabel}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </>
  );
}
