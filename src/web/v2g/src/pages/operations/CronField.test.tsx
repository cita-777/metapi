// @vitest-environment jsdom
import { useState } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { chooseOption, renderPage, setupPageTests } from '@/testing/page';
import { CronField, cronLabel, readCron } from './CronField';

setupPageTests();

describe('读懂执行时间', () => {
  it.each([
    ['0 8 * * *', '每天 08:00'],
    ['5 23 * * *', '每天 23:05'],
    ['0 * * * *', '每小时'],
    ['0 */6 * * *', '每 6 小时'],
    // 5 小时不能整除一天，每天零点会重新计时，不能写成“每 5 小时”。
    ['0 */5 * * *', '0 */5 * * *'],
    ['60 8 * * *', '60 8 * * *'],
    ['30 8 * * 1', '30 8 * * 1'],
  ])('%s 写成“%s”', (expression, label) => {
    expect(cronLabel(expression)).toBe(label);
  });

  it('前后的空格不影响识别', () => {
    expect(readCron(' 0 8 * * * ')).toEqual({ mode: 'daily', time: '08:00' });
  });
});

function Harness({ initial }: { initial: string }) {
  const [value, setValue] = useState(initial);
  return (
    <>
      <CronField label="签到时间" value={value} onChange={setValue} />
      <output>{value}</output>
    </>
  );
}
const saved = () => screen.getByRole('status').textContent;

describe('选择执行时间', () => {
  it('每天几点只要选时间', () => {
    renderPage(<Harness initial="0 8 * * *" />);
    fireEvent.change(screen.getByLabelText('签到时间'), { target: { value: '21:30' } });
    expect(saved()).toBe('30 21 * * *');
  });

  it('改成每隔几小时，再选间隔', async () => {
    renderPage(<Harness initial="0 8 * * *" />);
    await chooseOption('签到时间的频率', '每隔几小时');
    expect(saved()).toBe('0 */6 * * *');
    await chooseOption('签到时间', '每 1 小时');
    expect(saved()).toBe('0 * * * *');
  });

  it('填错时，错误说明和输入框关联', () => {
    renderPage(
      <CronField label="签到时间" value="0 8" onChange={() => {}} aria-invalid aria-describedby="why" />,
    );
    const input = screen.getByRole('textbox', { name: '签到时间' });
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(input.getAttribute('aria-describedby')).toBe('why');
  });

  it('特殊安排可以自己写表达式，从常用方式切过来时保留原来的内容', async () => {
    renderPage(<Harness initial="0 8 * * *" />);
    await chooseOption('签到时间的频率', '自定义 Cron');
    const input = screen.getByRole('textbox', { name: '签到时间' });
    expect(input).toHaveProperty('value', '0 8 * * *');
    fireEvent.change(input, { target: { value: '30 8 * * 1' } });
    expect(saved()).toBe('30 8 * * 1');
  });
});
