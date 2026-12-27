import type { Meta, StoryObj } from '@storybook/react-vite';
import { Layers, Pencil } from 'lucide-react';
import { MemoryRouter } from 'react-router-dom';
import { TileWall } from '@/components/shared/Ledger';
import { Button } from '@/components/ui/button';
import { Switch } from '@/components/ui/controls';
import { SiteCard } from '@/pages/management/SiteCard';
import { formatInteger } from '../../../domain/displayFormat';
import type { Scenario } from '@/demo/fixtures/scenarios';
import { siteRecords } from '../fixtures/resources';

const meta = {
  title: 'v2g/站点卡片',
  component: SiteWall,
  argTypes: { scenario: { control: false } },
  decorators: [(Story) => <MemoryRouter><Story /></MemoryRouter>],
} satisfies Meta<typeof SiteWall>;

export default meta;
type Story = StoryObj<typeof meta>;

const menu = [{ label: '编辑', icon: <Pencil />, onSelect: () => {} }];

function SiteWall({ scenario }: { scenario: Scenario }) {
  return (
    <TileWall
      label="站点"
      rows={siteRecords(scenario)}
      nameOf={({ site }) => site.name}
      searchText={({ site }) => site.name}
      batch={() => <Button size="xs" variant="ghost">启用</Button>}
      tile={({ site, accounts }, slot) => (
        <SiteCard
          site={site}
          accounts={accounts}
          slot={slot}
          placed={(account) => account}
          menu={menu}
          control={<Switch size="sm" className="max-md:hidden" aria-label={`启用站点 ${site.name}`} checked={site.status === 'active'} />}
          connection={(account) => ({
            menu,
            repair: account.status === 'expired' && <Button size="xs">更新凭据</Button>,
            models: (
              <button type="button" className="cb-faint inline-flex items-center gap-1.5 tabular-nums">
                <Layers className="size-3.5" aria-hidden="true" />
                {formatInteger(account.modelCount)}
              </button>
            ),
          })}
          onOpen={() => {}}
          onOpenConnection={() => {}}
          onConnect={() => {}}
        />
      )}
    />
  );
}

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = {
  name: '超长文本，展开全部连接',
  args: { scenario: 'LongText' },
  play: async ({ canvas, userEvent }) => {
    await userEvent.click(canvas.getByRole('button', { name: /还有 \d+ 个/ }));
  },
};
