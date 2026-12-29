/** 数字和分隔符平均按半个字宽估算。外层用 @container 提供整行宽度，缩到正文字号后再换行。 */
export function numberFontSize(text: string, maxRem: number) {
  return `clamp(1rem, 100cqi / ${text.length * 0.5}, ${maxRem}rem)`;
}

/** 大字号的数值，后面的单位小一号，但不小于正文。字号由外层决定。 */
export function BigNumber({ text }: { text: string }) {
  const [, value = text, unit = ''] = /^([\d.,]+)\s*(.*)$/.exec(text) ?? [];
  return (
    <span translate="no" className="font-semibold tracking-[-0.05em] [font-variant-numeric:proportional-nums]">
      {value}
      {unit && <span className="ml-[0.14em] text-[max(0.42em,0.875rem)] tracking-[-0.01em]">{unit}</span>}
    </span>
  );
}
