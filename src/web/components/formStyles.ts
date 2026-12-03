import type { CSSProperties } from 'react';

// 与 index.css 的角色 token 共用尺寸，供需要局部布局的受控表单组合。
export const formInputStyle: CSSProperties = {
  width: '100%',
  minWidth: 0,
  minHeight: 'var(--control-height)',
  padding: '9px 14px',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  fontFamily: 'var(--font-sans)',
  fontSize: 'var(--font-size-body)',
  lineHeight: '20px',
  background: 'var(--color-bg)',
  color: 'var(--color-text-primary)',
};

export const formFieldLabelStyle: CSSProperties = {
  display: 'block',
  fontSize: 'var(--font-size-label)',
  fontWeight: 600,
  lineHeight: 1.5,
  marginBottom: 'var(--space-2)',
  color: 'var(--color-text-secondary)',
};
