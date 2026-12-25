import type { Meta, StoryObj } from '@storybook/react-vite';
import { InkDock } from '@/components/shared/InkDock';
import { Button } from '@/components/ui/button';
import { sample } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/操作条',
  component: UnsavedChanges,
  argTypes: { scenario: { control: false } },
} satisfies Meta<typeof UnsavedChanges>;

export default meta;
type Story = StoryObj<typeof meta>;

function UnsavedChanges({ scenario }: { scenario: Scenario }) {
  return (
    <InkDock
      label="未保存的设置"
      start="999,999 项改动"
      alert={scenario === 'Error' && `保存失败：${sample('LongText').model}`}
      end={<Button size="sm">保存</Button>}
    >
      {['放弃', '启用', '停用', '刷新余额', '读取模型', '重置冷却', '删除'].map((label) => (
        <Button key={label} size="sm" variant="ghost">{label}</Button>
      ))}
    </InkDock>
  );
}

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const Error: Story = { name: '错误', args: { scenario: 'Error' } };
