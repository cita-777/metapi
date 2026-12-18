import type { Meta, StoryObj } from '@storybook/react-vite';
import { Card, Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/primitives';
import { ResourceFeedback } from '@/pages/management/ResourceFeedback';
import { formatInteger } from '../../../domain/displayFormat';
import { rows, yuan } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/表格',
  component: UsageTable,
  argTypes: { scenario: { control: false } },
} satisfies Meta<typeof UsageTable>;

export default meta;
type Story = StoryObj<typeof meta>;

function UsageTable({ scenario }: { scenario: Scenario }) {
  return (
    <Card>
      <Table aria-label="用量明细">
        <TableHeader>
          <TableRow>
            {['站点', '模型', '路由', 'Token', '费用', '单位价格'].map(label => (
              <TableHead key={label}>{label}</TableHead>
            ))}
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows(scenario).map(item => (
            <TableRow key={item.site}>
              <TableCell translate="no">{item.site}</TableCell>
              <TableCell translate="no">{item.model}</TableCell>
              <TableCell translate="no">{item.route}</TableCell>
              <TableCell>{formatInteger(item.tokens)}</TableCell>
              <TableCell>{yuan(item.amount)}</TableCell>
              <TableCell>{item.unitPrice}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
      <ResourceFeedback
        loading={scenario === 'Loading'}
        error={scenario === 'Error' ? '用量明细读取失败。' : null}
        notice={scenario === 'Empty' ? '暂无用量明细' : undefined}
      />
    </Card>
  );
}

export const Normal: Story = { name: '正常', args: { scenario: 'Normal' } };
export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
export const Empty: Story = { name: '空', args: { scenario: 'Empty' } };
export const Loading: Story = { name: '加载中', args: { scenario: 'Loading' } };
export const Error: Story = { name: '错误', args: { scenario: 'Error' } };
