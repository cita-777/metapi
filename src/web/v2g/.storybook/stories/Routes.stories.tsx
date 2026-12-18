import type { Meta, StoryObj } from '@storybook/react-vite';
import { MemoryRouter } from 'react-router-dom';
import RoutesPage from '@/pages/RoutesPage';
import { routes } from '../fixtures/routes';

const meta = {
  title: 'v2g/路由详情',
  component: RoutesPage,
  decorators: [
    (Story) => <MemoryRouter initialEntries={['/routes?edit=1']}><Story /></MemoryRouter>,
  ],
} satisfies Meta<typeof RoutesPage>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Normal: Story = { name: '正常', beforeEach: () => routes('Normal') };
export const ExtremeNumbers: Story = { name: '极端数字', beforeEach: () => routes('ExtremeNumbers') };
export const LongText: Story = { name: '超长文本', beforeEach: () => routes('LongText') };
export const Empty: Story = { name: '空', beforeEach: () => routes('Empty') };
export const Loading: Story = { name: '加载中', beforeEach: () => routes('Loading') };
export const Error: Story = { name: '错误', beforeEach: () => routes('Error') };
