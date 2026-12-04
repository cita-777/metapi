import { useId } from 'react';
import { formInputStyle } from '../../components/formStyles.js';
import { tr } from '../../i18n.js';

export default function AccountProxyField({ value, onChange }: {
  value: string;
  onChange: (value: string) => void;
}) {
  const id = useId();
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <label htmlFor={id} style={{ fontSize: 13 }}>{tr('连接代理（可选）')}</label>
      <input
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        placeholder="http://127.0.0.1:7890"
        autoComplete="off"
        spellCheck={false}
        style={formInputStyle}
      />
      <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
        {tr('留空时使用站点或系统代理；填写后用于此连接的验证和后续请求。')}
      </div>
    </div>
  );
}
