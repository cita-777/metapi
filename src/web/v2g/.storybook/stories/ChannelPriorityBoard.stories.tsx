import { useState } from 'react';
import type { Meta, StoryObj } from '@storybook/react-vite';
import { MemoryRouter } from 'react-router-dom';
import { connectionNamer } from '@/pages/management/connectionNames';
import { RouteChannels } from '@/pages/routes/RouteChannels';
import { sharesOf } from '@/pages/routes/weights';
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
  const view = projectRoutesResources(
    { routes: [{ ...record, channels }], decisions: {}, models: marketplace([catalogModel]).models },
    connectionNamer([]),
  );
  return { route: view.routes[0]!, connections: view.connById };
}

function Channels({ scenario }: { scenario: Scenario }) {
  return <EditableChannels key={scenario} {...board(scenario)} />;
}

function EditableChannels({ route, connections }: ReturnType<typeof board>) {
  const [channels, setChannels] = useState(route.channels);
  const current = { ...route, channels };
  const rates = new Map<string, number>();
  return (
    <div className="mx-auto max-w-[520px]">
      <RouteChannels
        route={current}
        preview={{
          route: current, rates, mixOf: (serving) => sharesOf(serving, rates),
          guessing: false, unavailable: false, error: undefined, retry: () => {},
        }}
        locked={false}
        connectionOf={(channel) => connections.get(channel.connId)}
        failureOf={() => undefined}
        onChange={setChannels}
        onEnableConnection={() => {}}
        tokensFor={() => []}
        excludeActionFor={() => undefined}
      />
    </div>
  );
}

export const ExtremeNumbers: Story = { name: '极端数字', args: { scenario: 'ExtremeNumbers' } };
export const LongText: Story = { name: '超长文本', args: { scenario: 'LongText' } };
