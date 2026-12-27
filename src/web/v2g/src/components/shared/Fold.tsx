import type { ReactNode } from 'react';
import { AnimatePresence, motion, useReducedMotion } from 'motion/react';
import { CORBEL_CALM } from '@/components/ui/corbel-dashboard';

/** 不再需要的一块内容收起来，下面的跟着上移，不会突然跳一下。放在 space-y 容器里，间距也一起收掉。 */
export function Fold({ children }: { children: ReactNode }) {
  const still = useReducedMotion();
  return (
    <AnimatePresence initial={false}>
      {children && (
        <motion.div
          key="fold"
          exit={{ height: 0, opacity: 0, marginBottom: 0, overflow: 'hidden' }}
          transition={still ? { duration: 0 } : { duration: 0.45, ease: CORBEL_CALM }}
        >
          {children}
        </motion.div>
      )}
    </AnimatePresence>
  );
}
