import { useMemo, useState, type ReactNode } from 'react';
import { X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { Input } from '@/components/ui/controls';

/** 选出多项。知道有哪些时可以搜索，也能直接输入列表里没有的内容。 */
export function TagPicker({
  values,
  onChange,
  label,
  placeholder,
  available = [],
  icon,
  allowCustom = true,
}: {
  values: readonly string[];
  onChange: (values: string[]) => void;
  label: string;
  /** 还没有选时显示，例如“不限”。 */
  placeholder?: string;
  available?: readonly string[];
  /** 放在名称前面的图标。 */
  icon?: (value: string) => ReactNode;
  allowCustom?: boolean;
}) {
  const [input, setInput] = useState('');
  const options = useMemo(() => {
    const chosen = new Set(values);
    return available
      .filter((name) => !chosen.has(name))
      .map((name) => ({ value: name, label: name }));
  }, [available, values]);
  const add = (name: string) => {
    const value = name.trim();
    if (!value) return;
    onChange([...new Set([...values, value])]);
    setInput('');
  };
  const prompt = values.length > 0 ? '继续添加' : placeholder;
  return (
    <div className="grid min-w-0 gap-2.5">
      {available.length > 0 ? (
        <Combobox
          aria-label={label}
          translateLabels={false}
          customHint={allowCustom ? '添加输入的内容' : undefined}
          options={options}
          value=""
          placeholder={prompt}
          onValueChange={add}
        />
      ) : (
        <div className="flex gap-2">
          <Input
            aria-label={label}
            value={input}
            placeholder={prompt}
            onChange={(event) => setInput(event.target.value)}
            // 输入后没有点“添加”就去保存，也算进去。
            onBlur={() => add(input)}
            onKeyDown={(event) => {
              if (event.key !== 'Enter' || event.nativeEvent.isComposing) return;
              event.preventDefault();
              add(input);
            }}
          />
          <Button variant="secondary" className="h-11" onClick={() => add(input)}>
            添加
          </Button>
        </div>
      )}
      {values.length > 0 && (
        <ul
          aria-label={`已选的${label}`}
          className="flex max-h-44 flex-wrap items-center gap-1.5 overflow-y-auto"
        >
          {values.map((name) => (
            <li
              key={name}
              className="cb-well flex h-8 max-w-full items-center gap-2 rounded-full pr-1.5 pl-3 text-xs font-medium"
            >
              {icon?.(name)}
              <span translate="no" title={name} className="truncate">
                {name}
              </span>
              <button
                type="button"
                aria-label={`移除 ${name}`}
                onClick={() => onChange(values.filter((value) => value !== name))}
                className="grid size-5 shrink-0 cursor-pointer place-items-center rounded-full text-muted-foreground outline-none hover:bg-[var(--cb-line)] hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/40"
              >
                <X className="size-3" />
              </button>
            </li>
          ))}
          {values.length > 1 && (
            <li>
              <Button size="xs" variant="ghost" onClick={() => onChange([])}>
                清空
              </Button>
            </li>
          )}
        </ul>
      )}
    </div>
  );
}
