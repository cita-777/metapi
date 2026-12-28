import type { ReactNode } from 'react';
import { motion, useReducedMotion } from 'motion/react';
import { CORBEL_CALM } from '@/components/ui/corbel-dashboard';
import { cn } from '@/lib/utils';

/** 平时只露出第一行，展开后在原处写全，下面的行平滑让开。 */
export function Unfold({ open, children, className }: { open: boolean; children: ReactNode; className?: string }) {
  const still = useReducedMotion();
  return (
    <motion.div
      initial={false}
      animate={{ height: open ? 'auto' : '1.25rem' }}
      transition={still ? { duration: 0 } : { duration: 0.35, ease: CORBEL_CALM }}
      className={cn('min-w-0 overflow-clip', className)}
    >
      {children}
    </motion.div>
  );
}
