import { useState } from 'react';
import { Input } from '@/components/ui/controls';
import { Badge } from '@/components/ui/primitives';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';

export function ModelScope({ values, onChange, label = '允许使用的模型', empty = '不限制模型', available = [] }: {
  values: string[];
  onChange: (values: string[]) => void;
  label?: string;
  empty?: string;
  available?: string[];
}) {
  const [input, setInput] = useState('');
  const add = (name: string) => {
    const model = name.trim();
    if (!model) return;
    onChange([...new Set([...values, model])]);
    setInput('');
  };
  return <div className="space-y-3">
    <p className="text-sm font-medium">{label}</p>
    {available.length > 0 && <Combobox translateLabels={false} value="" options={available.map((name) => ({ value: name, label: name }))} onValueChange={add} aria-label={label} placeholder="选择已发现的模型…" />}
    <div className="flex gap-2">
      <Input aria-label={`${label}模型标识`} value={input} placeholder="输入模型标识" onChange={(event) => setInput(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); add(input); } }} />
      <Button type="button" variant="secondary" onClick={() => add(input)}>添加</Button>
    </div>
    <div className="flex max-h-40 flex-wrap gap-1.5 overflow-y-auto">
      {values.map((name) => <Badge key={name} variant="secondary" className="max-w-full"><span translate="no" className="truncate">{name}</span><button type="button" aria-label={`移除模型 ${name}`} onClick={() => onChange(values.filter((value) => value !== name))}>×</button></Badge>)}
      {values.length === 0 && <span className="text-xs text-muted-foreground">{empty}</span>}
    </div>
    {values.length > 0 && <Button type="button" size="xs" variant="ghost" onClick={() => onChange([])}>清空模型选择</Button>}
  </div>;
}
