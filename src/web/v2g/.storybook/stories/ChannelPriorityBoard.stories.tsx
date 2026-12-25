import type { Meta, StoryObj } from '@storybook/react-vite';
import { MemoryRouter } from 'react-router-dom';
import { ChannelPriorityBoard } from '@/pages/routes/ChannelPriorityBoard';
import { ChannelRow } from '@/pages/routes/ChannelRow';
import { channelName } from '@/pages/routes/routePresentation';
import { projectRoutesResources } from '@/pages/routes/useRoutesResources';
import { marketplace, routeFixture } from '@/demo/fixtures/routes';
import { sample } from '@/demo/fixtures/scenarios';
import type { Scenario } from '@/demo/fixtures/scenarios';

const meta = {
  title: 'v2g/通道分档',
  component: Channels,
  argTypes: { scenario: { control: false } },
  decorators: [(Story) => <MemoryRouter><Story /></MemoryRouter>],
} satisfies Meta<typeof Channels>;

export default meta;
type Story = StoryObj<typeof meta>;

/** 12 条通道，每档 2 条，其中有停用的通道、停用的连接和失效的凭据。 */
function board(scenario: Scenario) {
  const { record, catalogModel } = routeFixture(scenario, { members: Array.from({ length: 12 }, (_, index) => index) });
  const channels = record.channels.map((channel, index) => ({
    ...channel,
    enabled: index !== 3,
    account: {
      ...channel.account,
      username: scenario === 'LongText' ? sample(scenario, index).route : channel.account.username,
      status: index === 1 ? 'expired' : index === 2 ? 'disabled' : 'active',
    },
  }));
  const view = projectRoutesResources({
    routes: [{ ...record, channels }],
    decisions: {},
    models: marketplace([catalogModel]).models,
  });
  return { route: view.state.routes[0]!, connections: view.connById };
}

function Channels({ scenario }: { scenario: Scenario }) {
  const { route, connections } = board(scenario);
  const noop = () => {};
  return (
    // 和编辑路由的抽屉内容区一样宽。
    <div className="mx-auto" style={{ maxWidth: 520 }}>
      <ChannelPriorityBoard
        channels={route.channels}
        strategy={route.strategy}
        nameOf={(channel) => channelName(route, connections.get(channel.connId)!)}
        onReorder={noop}
        renderChannel={({ channel, bucketIndex, bucketCount, isDragging }) => (
          <ChannelRow
            route={route}
            channel={channel}
            connection={connections.get(channel.connId)}
            share={bucketIndex === 0 ? 0.4 : 50}
            weighted
            tier={bucketIndex}
            tiers={bucketCount + 1}
            extensible
            locked={false}
            dragging={isDragging}
            tokens={[]}
            onPatch={noop}
            onTierChange={noop}
            onRemove={noop}
            onEnableConnection={noop}
          />
        )}
      />
    </div>
  );
}

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
