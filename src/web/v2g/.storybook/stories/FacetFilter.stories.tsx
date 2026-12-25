import { useState } from 'react';
import type { Meta, StoryObj } from '@storybook/react-vite';
import { expect, screen } from 'storybook/test';
import { FacetFilter } from '@/components/shared/FacetFilter';
import { CollectionToolbar, Paper } from '@/components/shared/Ledger';
import { sample } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/筛选',
  component: Filters,
  argTypes: { scenario: { control: false } },
} satisfies Meta<typeof Filters>;

export default meta;
type Story = StoryObj<typeof meta>;

function Filters({ scenario }: { scenario: Scenario }) {
  const [site, setSite] = useState<string | null>('30');
  const [model, setModel] = useState<string | null>('1');
  const [sort, setSort] = useState('recent');
  const options = (field: 'site' | 'model') =>
    Array.from({ length: 40 }, (_, index) => {
      const item = sample(scenario, index);
      return { key: String(index + 1), label: item[field], translate: false, count: item.tokens };
    });
  return (
    <Paper
      toolbar={
        <CollectionToolbar
          label="记录"
          query=""
          onQueryChange={() => {}}
          searchable
          filters={
            <FacetFilter
              groups={[
                { id: 'site', label: '站点', value: site, onChange: setSite, items: options('site') },
                { id: 'model', label: '模型', value: model, onChange: setModel, items: options('model') },
              ]}
              sort={{
                value: sort,
                onChange: setSort,
                items: [{ value: 'recent', label: '最近使用' }, { value: 'name', label: '名称' }],
              }}
            />
          }
        />
      }
    >
      {null}
    </Paper>
  );
}

const open: Story['play'] = async ({ canvas, userEvent }) => {
  await userEvent.click(canvas.getByRole('button', { name: '筛选' }));
  // 面板挂在 main 外面，布局检查量不到，在这里确认选项没有横向撑出面板。
  const panel = (await screen.findByRole('group', { name: '站点' })).parentElement!;
  await expect(panel.scrollWidth).toBeLessThanOrEqual(panel.clientWidth + 1);
};

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' }, play: open };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' }, play: open };
