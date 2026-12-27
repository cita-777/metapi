import type { Meta, StoryObj } from '@storybook/react-vite';
import { Money } from '@/components/shared/Money';
import { FactList, SpecFigures } from '@/components/shared/Specs';
import { formatCompactNumber, formatInteger, formatUsd } from '../../../domain/displayFormat';
import { sample } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/明细与金额',
  component: Details,
  argTypes: { scenario: { control: false } },
} satisfies Meta<typeof Details>;

export default meta;
type Story = StoryObj<typeof meta>;

function Details({ scenario }: { scenario: Scenario }) {
  const item = sample(scenario);
  return (
    // 这些组件只放在抽屉里，内容区最宽 520px。
    <div className="mx-auto space-y-6" style={{ maxWidth: 520 }}>
      <h2 translate="no" title={item.route} className="truncate font-semibold">{item.route}</h2>
      <SpecFigures
        items={[
          { label: '成功率', value: '100.0%' },
          { label: 'Token', value: formatCompactNumber(item.tokens), title: formatInteger(item.tokens) },
          { label: '费用', value: formatUsd(item.amount), title: formatUsd(item.amount, { exact: true }) },
        ]}
      />
      <FactList
        items={[
          { label: '站点', value: <span translate="no">{item.site}</span> },
          { label: '模型', value: <span translate="no">{item.model}</span> },
          { label: 'Token', value: formatInteger(item.tokens) },
          { label: '费用', value: <Money value={item.amount} /> },
          { label: '小额费用', value: <Money value={0.0000123} /> },
          { label: '负余额', value: <Money value={-item.amount} compact /> },
          { label: '备注', value: '' },
        ]}
      />
    </div>
  );
}

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
