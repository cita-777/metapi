import { motion } from 'motion/react';

/**
 * 详情正开着的那一条。行铺一层底色，卡片外面套一个框；换到另一条时滑过去，不是一处灭一处亮。
 * 放在带 position 和 isolation 的行或卡片里面。
 */
export function OpenMark({ shape = 'row' }: { shape?: 'row' | 'tile' }) {
  return (
    <motion.span
      layoutId={`metapi-open-${shape}`}
      aria-hidden="true"
      data-open-mark={shape}
      className="cb-open-mark"
      style={{ borderRadius: shape === 'row' ? 14 : 27 }}
      transition={{ type: 'spring', stiffness: 420, damping: 36, mass: 0.7 }}
    />
  );
}
