import { useEffect, useState, type ComponentProps } from 'react';
import { Check, Copy } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { toast } from '@/components/ui/toast';
import { copyToClipboard } from '../../../../browser';
import { isAbortError } from '../../../../components/useAsyncResource';

/**
 * 写进剪贴板，返回有没有写成，没写成的原因在这里说明。要先向服务器读取的内容传 Promise。
 * 浏览器不让写剪贴板时，blocked 负责把内容显示出来手动复制。
 */
export async function copyText(content: string | Promise<string>, blocked?: (text: string) => void): Promise<boolean> {
  try {
    await copyToClipboard(content);
    return true;
  } catch {
    try {
      const text = await content;
      if (blocked) blocked(text);
      else toast.error('未能访问剪贴板，请手动复制');
    } catch (error) {
      if (!isAbortError(error)) toast.failed(error instanceof Error ? error : '操作失败');
    }
    return false;
  }
}

/** 复制按钮，复制好以后在原处打勾。 */
export function CopyButton({
  value,
  blocked,
  children,
  size = 'icon-xs',
  variant = 'ghost',
  title = children ? undefined : '复制',
  ...button
}: Omit<ComponentProps<typeof Button>, 'value' | 'onClick' | 'asChild'> & {
  /** 要复制的内容。要先向服务器读取的传函数，点了才读。 */
  value: string | (() => Promise<string>);
  blocked?: (text: string) => void;
}) {
  const [reading, setReading] = useState(false);
  // 复制成功的次数，连着点每次都重新打勾。过一会儿归零，换回原来的图标。
  const [copied, setCopied] = useState(0);
  useEffect(() => {
    if (copied === 0) return;
    const timer = setTimeout(() => setCopied(0), 1800);
    return () => clearTimeout(timer);
  }, [copied]);
  const copy = async () => {
    if (reading) return;
    setReading(true);
    const done = await copyText(typeof value === 'string' ? value : value(), blocked);
    setReading(false);
    setCopied((times) => (done ? times + 1 : 0));
  };
  return (
    <>
      <Button
        {...button}
        size={size}
        variant={variant}
        title={title}
        aria-busy={reading || undefined}
        onClick={() => {
          void copy();
        }}
      >
        {copied > 0 ? <Check key={copied} className="cb-check" /> : <Copy />}
        {children}
      </Button>
      <span aria-live="polite" className="sr-only">
        {copied > 0 ? '已复制' : ''}
      </span>
    </>
  );
}
