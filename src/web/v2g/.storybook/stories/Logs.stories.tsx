import type { Meta, StoryObj } from '@storybook/react-vite';
import { MemoryRouter } from 'react-router-dom';
import LogsPage from '@/pages/LogsPage';
import { usage } from '../fixtures/usage';

const meta = {
  title: 'v2g/使用日志',
  component: LogsPage,
  decorators: [
    (Story) => <MemoryRouter initialEntries={['/proxy-logs']}><Story /></MemoryRouter>,
  ],
} satisfies Meta<typeof LogsPage>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Normal: Story = { name: '正常', beforeEach: () => usage('Normal') };
export const ExtremeNumbers: Story = { name: '极端数字', beforeEach: () => usage('ExtremeNumbers') };
export const LongText: Story = { name: '超长文本', beforeEach: () => usage('LongText') };
export const Empty: Story = { name: '空', beforeEach: () => usage('Empty') };
export const Loading: Story = { name: '加载中', beforeEach: () => usage('Loading') };
export const Error: Story = { name: '错误', beforeEach: () => usage('Error') };
