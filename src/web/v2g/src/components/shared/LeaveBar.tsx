import { useLayoutEffect, useRef } from 'react';
import { AnimatePresence, motion } from 'motion/react';
import { X } from 'lucide-react';
import { Button } from '@/components/ui/button';

/**
 * 有没保存的更改又要离开时，墨色条盖住面板底部的按钮，就在原处问：保存、不保存，还是接着改。
 * 焦点放在“保存”上，按回车就是保存以后去刚才要去的地方。
 */
export function LeaveBar({
  asking,
  onSave,
  onDiscard,
  onStay,
}: {
  asking: boolean;
  onSave?: () => void;
  onDiscard: () => void;
  onStay: () => void;
}) {
  return (
    <AnimatePresence>
      {asking && (
        <motion.div
          data-still
          initial={{ opacity: 0, y: 14 }}
          animate={{ opacity: 1, y: 0 }}
          exit={{ opacity: 0, y: 8, transition: { duration: 0.14 } }}
          transition={{ duration: 0.32, ease: [0.16, 1, 0.3, 1] }}
          className="absolute inset-x-2.5 bottom-2.5 z-10"
        >
          <Question onSave={onSave} onDiscard={onDiscard} onStay={onStay} />
        </motion.div>
      )}
    </AnimatePresence>
  );
}

function Question({ onSave, onDiscard, onStay }: Omit<Parameters<typeof LeaveBar>[0], 'asking'>) {
  const first = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => {
    first.current?.focus({ preventScroll: true });
  }, []);
  return (
    <div
      role="alertdialog"
      aria-label="更改还没保存"
      className="cb-ocean cb-ink cb-lifted flex min-h-13 items-center gap-1.5 rounded-[14px]! py-2 pr-2 pl-5"
    >
      <p className="mr-auto min-w-0 text-control font-semibold">更改还没保存</p>
      <Button ref={onSave ? undefined : first} type="button" size="sm" variant="ghost" onClick={onDiscard}>
        不保存
      </Button>
      {onSave && (
        <Button ref={first} type="button" size="sm" onClick={onSave}>
          保存
        </Button>
      )}
      <Button type="button" size="icon-sm" variant="ghost" aria-label="继续编辑" title="继续编辑" onClick={onStay}>
        <X />
      </Button>
    </div>
  );
}
