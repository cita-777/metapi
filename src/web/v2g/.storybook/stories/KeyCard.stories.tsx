import type { Meta, StoryObj } from '@storybook/react-vite';
import { Pencil } from 'lucide-react';
import { MemoryRouter } from 'react-router-dom';
import { TileWall } from '@/components/shared/Ledger';
import { Switch } from '@/components/ui/controls';
import { KeyCard } from '@/pages/management/KeyCard';
import type { Scenario } from '@/demo/fixtures/scenarios';
import { downstreamKeys } from '../fixtures/resources';

const meta = {
  title: 'v2g/密钥卡片',
  component: KeyWall,
  argTypes: { scenario: { control: false } },
  decorators: [(Story) => <MemoryRouter><Story /></MemoryRouter>],
} satisfies Meta<typeof KeyWall>;

export default meta;
type Story = StoryObj<typeof meta>;

function KeyWall({ scenario }: { scenario: Scenario }) {
  return (
    <TileWall
      label="密钥"
      rows={downstreamKeys(scenario).map((key) => ({ id: String(key.id), key }))}
      nameOf={({ key }) => key.name}
      searchText={({ key }) => key.name}
      tile={({ key }, slot) => (
        <KeyCard
          value={key}
          slot={slot}
          menu={[{ label: '编辑', icon: <Pencil />, onSelect: () => {} }]}
          control={<Switch size="sm" className="max-md:hidden" aria-label={`启用密钥 ${key.name}`} checked={key.enabled} />}
          readKey={async () => 'sk-synthetic'}
          onOpen={() => {}}
          onUsage={() => {}}
        />
      )}
    />
  );
}

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
