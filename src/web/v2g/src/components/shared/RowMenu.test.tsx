// @vitest-environment jsdom
import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { expect, it, vi } from 'vitest';
import { chooseFromMenu, confirmWith, renderPage, setupPageTests } from '@/testing/page';
import { RowMenu } from './RowMenu';

setupPageTests();

const confirm = { title: '删除这条记录？', description: '删除后不能恢复', confirmLabel: '确认删除' };

it('没有操作时不显示菜单按钮', () => {
  renderPage(<RowMenu name="甲" items={[]} />);
  expect(screen.queryByRole('button')).toBeNull();
});

it('普通操作直接执行，链接打开对应的页面', async () => {
  const onSelect = vi.fn();
  const view = renderPage(
    <RowMenu
      name="甲"
      items={[
        { label: '编辑', onSelect },
        { label: '看日志', to: '/logs?q=1' },
      ]}
    />,
  );
  await chooseFromMenu('甲', '编辑');
  expect(onSelect).toHaveBeenCalledOnce();
  await waitFor(() => expect(screen.queryByRole('menu')).toBeNull());
  await chooseFromMenu('甲', '看日志');
  expect(view.address()).toBe('/logs?q=1');
});

it('不便撤销的操作排在最后，确认后才执行', async () => {
  const onSelect = vi.fn();
  renderPage(
    <RowMenu name="甲" items={[{ label: '删除', onSelect, confirm }, { label: '编辑', onSelect: () => {} }]} />,
  );
  fireEvent.click(screen.getByRole('button', { name: '更多操作 甲' }));
  expect((await screen.findAllByRole('menuitem')).map((item) => item.textContent)).toEqual(['编辑', '删除']);
  fireEvent.click(screen.getByRole('menuitem', { name: '删除' }));
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog.textContent).toContain('删除后不能恢复');
  fireEvent.click(within(dialog).getByRole('button', { name: '取消' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(onSelect).not.toHaveBeenCalled();
  await chooseFromMenu('甲', '删除');
  await confirmWith('确认删除');
  expect(onSelect).toHaveBeenCalledOnce();
});
