import { expect, it } from 'vitest';
import { cn } from './utils';

it('命名字号和语义前景色互不覆盖，同组字号仍按最后一个生效', () => {
  expect(cn('text-sm text-primary-foreground', 'text-control')).toBe('text-primary-foreground text-control');
  expect(cn('text-control text-primary', 'text-title')).toBe('text-primary text-title');
  expect(cn('text-title', 'text-xs')).toBe('text-xs');
});

it('控件圆角可以被调用方改成胶囊', () => {
  expect(cn('rounded-control h-11', 'rounded-full')).toBe('h-11 rounded-full');
});
