import type { Meta, StoryObj } from '@storybook/react-vite';
import { Stats } from '@/components/shared/ManagementUi';
import { ResourceFeedback } from '@/pages/management/ResourceFeedback';
import { sample, yuan } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/统计卡',
  component: Statistics,
  argTypes: { scenario: { control: false } },
} satisfies Meta<typeof Statistics>;

export default meta;
type Story = StoryObj<typeof meta>;

function Statistics({ scenario }: { scenario: Scenario }) {
  const item = sample(scenario);
  const available = scenario !== 'Loading' && scenario !== 'Error' && scenario !== 'Empty';
  return (
    <>
      <ResourceFeedback
        loading={scenario === 'Loading'}
        error={scenario === 'Error' ? '统计读取失败，请稍后重试。' : null}
        notice={scenario === 'Empty' ? '暂无统计数据' : undefined}
      />
      <Stats items={[
        { label: 'Token 用量', value: available ? item.tokens : '—', hint: available ? item.model : undefined },
        { label: '累计费用', value: available ? yuan(item.amount) : '—', hint: available ? item.site : undefined },
        { label: '单位价格', value: available ? String(item.unitPrice) : '—' },
        { label: '路由', value: available ? item.route : '—' },
      ]} />
    </>
  );
}

export const Normal: Story = { name: '正常', args: { scenario: 'Normal' } };
export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
export const Empty: Story = { name: '空', args: { scenario: 'Empty' } };
export const Loading: Story = { name: '加载中', args: { scenario: 'Loading' } };
export const Error: Story = { name: '错误', args: { scenario: 'Error' } };
