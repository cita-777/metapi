import type { BalanceConversion } from '../../shared/officialBalance.js';

export function BalanceConversionNote({ conversion }: { conversion: BalanceConversion }) {
  const { cny, cnyPerUsd, usd } = conversion;
  const dollars = usd === undefined ? '' : ` ${usd < 0 ? '−' : '+'} ${Math.abs(usd)} USD`;
  return (
    <span>
      <span>按设置汇率折算</span>{' '}
      <span translate="no">{`${cny} CNY ÷ ${cnyPerUsd}${dollars}`}</span>
    </span>
  );
}
