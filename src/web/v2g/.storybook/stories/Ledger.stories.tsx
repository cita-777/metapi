import type { Meta, StoryObj } from '@storybook/react-vite';
import { Trash2 } from 'lucide-react';
import { MemoryRouter } from 'react-router-dom';
import { Ledger } from '@/components/shared/Ledger';
import { EmptyMessage } from '@/components/shared/ManagementUi';
import { Money } from '@/components/shared/Money';
import { Monogram } from '@/components/shared/Monogram';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { formatInteger } from '../../../domain/displayFormat';
import { sample } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/列表',
  component: Records,
  argTypes: { scenario: { control: false } },
  decorators: [(Story) => <MemoryRouter><Story /></MemoryRouter>],
} satisfies Meta<typeof Records>;

export default meta;
type Story = StoryObj<typeof meta>;

function Records({ scenario }: { scenario: Scenario }) {
  const rows = Array.from({ length: scenario === 'Empty' ? 0 : 45 }, (_, index) => ({
    id: String(index + 1),
    ...sample(scenario, index),
  }));
  return (
    <Ledger
      label="记录"
      rows={rows}
      searchText={(row) => row.route}
      views={{
        label: '状态',
        value: 'all',
        onChange: () => {},
        items: [
          { id: 'all', label: '全部', count: rows.length },
          { id: 'attention', label: '需要处理', count: 12 },
          { id: 'disabled', label: '已停用', count: 9 },
        ],
      }}
      empty={<EmptyMessage title="还没有记录" action={<Button>添加记录</Button>} />}
      batch={() => ['启用', '停用', '刷新余额', '读取模型', '删除'].map((label) => (
        <Button key={label} size="xs" variant="ghost">{label}</Button>
      ))}
      line={(row) => ({
        name: row.route,
        avatar: <Monogram name={row.site} state="on" />,
        subtitle: <span translate="no" title={row.site} className="block truncate">{row.site}</span>,
        cells: [
          { id: 'tokens', className: 'text-right tabular-nums max-sm:hidden', content: formatInteger(row.tokens) },
        ],
        value: <Money value={row.amount} compact />,
        control: <Switch size="sm" aria-label={`启用 ${row.route}`} checked className="max-md:hidden" />,
        menu: [{ label: '删除', icon: <Trash2 />, onSelect: () => {} }],
        onOpen: () => {},
      })}
    />
  );
}

export const Batch: Story = {
  name: '极端数字与批量操作',
  args: { scenario: 'ExtremeNumbers' },
  play: async ({ canvas, userEvent }) => {
    await userEvent.click(canvas.getByRole('checkbox', { name: '选择 对话路由 1' }));
    // 操作条浮在列表上是设计如此，滚到底部后测量它在文档流里的位置。
    (await canvas.findByRole('toolbar', { name: '批量操作' })).parentElement!.scrollIntoView({ block: 'end' });
    window.scrollTo(0, document.documentElement.scrollHeight);
  },
};
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
export const Empty: Story = { name: '空', args: { scenario: 'Empty' } };
