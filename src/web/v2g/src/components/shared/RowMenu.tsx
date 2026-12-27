import { useState, type ReactElement, type ReactNode } from 'react';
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
  /** 写在这一项右边的说明，例如延长以后到哪一天。 */
  note?: ReactNode;
  /** 站内链接。与 onSelect 二选一。 */
  to?: string;
  onSelect?: () => void;
  disabled?: boolean;
  /** 不便撤销的操作：先弹出确认，排在最后并用红色显示。 */
  confirm?: { title: ReactNode; description: ReactNode; confirmLabel: string };
}

function Item({ icon, label, note }: RowAction) {
  return (
    <>
      {icon}
      {label}
      {note && <span className="cb-faint ml-auto pl-6 text-xs tabular-nums">{note}</span>}
    </>
  );
}

/** 列表行和卡片上的“更多”菜单。 */
export function RowMenu({
  name,
  items,
  className,
  trigger,
}: {
  /** 这一行的名称，用于读屏。 */
  name: string;
  items: RowAction[];
  className?: string;
  /** 换成别的按钮，例如写着“延长”的。 */
  trigger?: ReactElement;
}) {
  // 点过的那一项留着，关上时文字不会先消失。
  const [asked, setAsked] = useState<RowAction | null>(null);
  const [asking, setAsking] = useState(false);
  const plain = items.filter((item) => !item.confirm);
  const risky = items.filter((item) => item.confirm);
  if (items.length === 0) return null;
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          {trigger ?? (
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label={`更多操作 ${name}`}
              className={className}
            >
              <Ellipsis className="size-4" />
            </Button>
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {plain.map((item) =>
            item.to ? (
              <DropdownMenuItem key={item.label} disabled={item.disabled} render={<Link to={item.to} />}>
                <Item {...item} />
              </DropdownMenuItem>
            ) : (
              <DropdownMenuItem key={item.label} disabled={item.disabled} onSelect={item.onSelect}>
                <Item {...item} />
              </DropdownMenuItem>
            ),
          )}
          {plain.length > 0 && risky.length > 0 && <DropdownMenuSeparator />}
          {risky.map((item) => (
            <DropdownMenuItem
              key={item.label}
              variant="destructive"
              disabled={item.disabled}
              onSelect={() => {
                setAsked(item);
                setAsking(true);
              }}
            >
              <Item {...item} />
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      {asked?.confirm && (
        <AlertDialog open={asking} onOpenChange={setAsking}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>{asked.confirm.title}</AlertDialogTitle>
              <AlertDialogDescription>{asked.confirm.description}</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>取消</AlertDialogCancel>
              <AlertDialogAction onClick={asked.onSelect}>
                {asked.confirm.confirmLabel}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      )}
    </>
  );
}
