import type { Meta, StoryObj } from '@storybook/react-vite';
import { MemoryRouter } from 'react-router-dom';
import { Feed, useFeedState } from '@/components/shared/Feed';
import { LineLamp } from '@/components/shared/Lamps';
import { LedgerRow } from '@/components/shared/Ledger';
import { EmptyMessage } from '@/components/shared/ManagementUi';
import { Money } from '@/components/shared/Money';
import { formatTimeLocal } from '../../../domain/displayFormat';
import { generatedAt, sample } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/分页记录',
  component: Records,
  argTypes: { scenario: { control: false } },
  decorators: [(Story) => <MemoryRouter><Story /></MemoryRouter>],
} satisfies Meta<typeof Records>;

export default meta;
type Story = StoryObj<typeof meta>;

const HOUR = 3_600_000;

function Records({ scenario }: { scenario: Scenario }) {
  const feed = useFeedState({ pageSize: 25 });
  const total = scenario === 'Empty' ? 0 : 1_234_567;
  const rows = Array.from({ length: Math.min(total, 25) }, (_, index) => ({
    id: index + 1,
    createdAt: new Date(Date.parse(generatedAt) - index * 5 * HOUR).toISOString(),
    ...sample(scenario, index),
  }));
  return (
    <Feed
      label="记录"
      feed={feed}
      rows={rows}
      total={total}
      status="ready"
      dateOf={(row) => row.createdAt}
      narrowed={false}
      onClear={() => {}}
      empty={<EmptyMessage title="还没有记录" />}
    >
      {(row) => (
        <LedgerRow
          line={{
            name: row.route,
            avatar: <LineLamp state={row.id % 5 === 0 ? 'error' : 'on'} />,
            subtitle: <span translate="no" title={row.site} className="block truncate">{row.site}</span>,
            cells: [{ id: 'time', className: 'cb-faint w-12 text-right max-sm:hidden', content: formatTimeLocal(row.createdAt) }],
            value: <Money value={row.amount} />,
            onOpen: () => {},
          }}
        />
      )}
    </Feed>
  );
}

export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
export const Empty: Story = { name: '空', args: { scenario: 'Empty' } };
