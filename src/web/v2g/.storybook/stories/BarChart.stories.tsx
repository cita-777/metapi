import type { Meta, StoryObj } from '@storybook/react-vite';
import { BarChart } from '@/components/liquid-charts/liquid/charts/bar';
import { buildLiquidChartConfig, useCorbelPalette } from '@/state/theme';
import { rows } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/Liquid Charts',
  component: ModelRanking,
  argTypes: { scenario: { control: false } },
} satisfies Meta<typeof ModelRanking>;

export default meta;
type Story = StoryObj<typeof meta>;

function ModelRanking({ scenario }: { scenario: Scenario }) {
  const palette = useCorbelPalette();
  return (
    <section className="cb-pane p-5 max-sm:p-4">
      <BarChart
        data={rows(scenario)}
        categoryKey="model"
        translateCategory={() => false}
        series={['tokens']}
        config={buildLiquidChartConfig(palette, [{ key: 'tokens', label: 'Token' }])}
        layout="horizontal"
        sort="descending"
        highlight="max"
        labels="all"
        height={284}
        format={{ kind: 'number', decimals: 0 }}
        label="模型 Token 用量排行"
        loading={scenario === 'Loading'}
        empty={scenario === 'Empty' && '暂无模型用量'}
        error={scenario === 'Error' && '模型用量读取失败'}
      />
    </section>
  );
}

export const Normal: Story = { name: '正常', args: { scenario: 'Normal' } };
export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
export const Empty: Story = { name: '空', args: { scenario: 'Empty' } };
export const Loading: Story = { name: '加载中', args: { scenario: 'Loading' } };
export const Error: Story = { name: '错误', args: { scenario: 'Error' } };
