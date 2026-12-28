// @vitest-environment jsdom
import { fireEvent, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { renderPage, setupPageTests } from '@/testing/page';
import { ChannelDetails } from './ChannelDetails';
import { buildDraftNewRoute, type RouteChannel, type RouteConnection } from './routePresentation';

setupPageTests();

describe('通道详情', () => {
  it('英文界面的禁用确认里，站点名和界面词条同名时也原样显示', async () => {
    localStorage.setItem('app_language', 'en');
    renderPage(
      <ChannelDetails
        route={buildDraftNewRoute('model-a')}
        channel={{ id: '1', modelId: 'model-a' } as unknown as RouteChannel}
        connection={{ site: '测试', latency: 0, balance: null } as unknown as RouteConnection}
        locked={false}
        tokens={[]}
        onTokenChange={() => {}}
        onExcludeModel={() => {}}
      />,
    );
    fireEvent.click(await screen.findByRole('button', { name: 'Disable on this site' }));
    expect((await screen.findByText('测试')).parentElement?.textContent).toBe('Disable this model on 测试?');
    expect(screen.getByText(/all connections at this site.*Save this route to remove.*manual channels/)).toBeTruthy();
  });
});
