import type { Meta, StoryObj } from '@storybook/react-vite';
import { Layers, Pencil } from 'lucide-react';
import { MemoryRouter } from 'react-router-dom';
import { expect } from 'storybook/test';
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
  const rows = siteRecords(scenario);
  if (scenario === 'ExtremeNumbers') {
    const account = rows[1].accounts[0];
    account.displayName = '待同步连接';
    account.modelCount = 0;
    account.balance = -1_234_567_890.12;
    account.balanceUsed = 9_876_543_210.12;
  }
  return (
    <TileWall
      label="站点"
      rows={rows}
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
            models: account.modelCount === 0 ? (
              <Button size="xs" variant="secondary">读取模型</Button>
            ) : (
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

export const ExtremeNumbers: Story = {
  name: '极端数字',
  args: { scenario: 'ExtremeNumbers' },
  play: async ({ canvas, userEvent }) => {
    await userEvent.click(canvas.getByRole('button', { name: '批量选择' }));
    const name = canvas.getByRole('button', { name: /^待同步连接，/ });
    const menu = canvas.getByRole('button', { name: '更多操作 待同步连接' });
    await expect(name.getBoundingClientRect().width).toBeGreaterThan(0);
    await expect(menu.getBoundingClientRect().right).toBeLessThanOrEqual(name.closest('article')!.getBoundingClientRect().right);
  },
};
export const LongText: Story = {
  name: '超长文本，展开全部连接',
  args: { scenario: 'LongText' },
  play: async ({ canvas, userEvent }) => {
    await userEvent.click(canvas.getByRole('button', { name: /还有 \d+ 个/ }));
  },
};
