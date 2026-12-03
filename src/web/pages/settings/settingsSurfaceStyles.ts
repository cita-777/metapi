import type { CSSProperties } from 'react';

export function getSettingsSurfaceStyles(isMobile: boolean) {
  const settingsModernCardStyle: CSSProperties = {
    padding: 'var(--surface-padding)',
    display: 'flex',
    flexDirection: 'column',
    gap: 16,
  };
  const settingsModernDangerCardStyle: CSSProperties = {
    ...settingsModernCardStyle,
    borderColor: 'color-mix(in srgb, var(--color-danger) 22%, var(--color-border))',
    background: 'linear-gradient(180deg, color-mix(in srgb, var(--color-danger-soft) 18%, var(--color-bg-card)) 0%, var(--color-bg-card) 100%)',
  };
  const settingsModernHeaderStyle: CSSProperties = {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    gap: 12,
    flexWrap: 'wrap',
  };
  const settingsModernTitleBlockStyle: CSSProperties = {
    display: 'grid',
    gap: 6,
    minWidth: 0,
  };
  const settingsModernTitleStyle: CSSProperties = {
    fontSize: 'var(--font-size-card)',
    fontWeight: 600,
    lineHeight: 1.4,
    color: 'var(--color-text-primary)',
  };
  const settingsModernDescriptionStyle: CSSProperties = {
    fontSize: 12,
    lineHeight: 1.6,
    color: 'var(--color-text-muted)',
  };
  const settingsModernPillRowStyle: CSSProperties = {
    display: 'flex',
    flexWrap: 'wrap',
    gap: 8,
  };
  const settingsModernCalloutStyle: CSSProperties = {
    display: 'grid',
    gap: 6,
    padding: '14px 16px',
    borderRadius: 'var(--radius-md)',
    border: '1px solid var(--color-border-light)',
    background: 'color-mix(in srgb, var(--color-bg) 82%, var(--color-bg-card))',
  };
  const settingsModernToggleStyle: CSSProperties = {
    display: 'flex',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    gap: isMobile ? 12 : 16,
    padding: '14px 16px',
    borderRadius: 'var(--radius-md)',
    border: '1px solid var(--color-border-light)',
    background: 'color-mix(in srgb, var(--color-bg) 78%, var(--color-bg-card))',
    cursor: 'pointer',
  };
  const settingsModernToggleCopyStyle: CSSProperties = {
    display: 'grid',
    gap: 6,
    minWidth: 0,
  };
  const settingsModernFieldCardStyle: CSSProperties = {
    display: 'grid',
    gap: 10,
    padding: '14px 16px',
    borderRadius: 'var(--radius-md)',
    border: '1px solid var(--color-border-light)',
    background: 'color-mix(in srgb, var(--color-bg) 82%, var(--color-bg-card))',
  };
  const settingsModernFieldLabelStyle: CSSProperties = {
    fontSize: 12,
    fontWeight: 600,
    color: 'var(--color-text-secondary)',
  };
  const settingsModernFieldHintStyle: CSSProperties = {
    fontSize: 12,
    lineHeight: 1.6,
    color: 'var(--color-text-muted)',
    marginTop: -2,
  };
  const settingsModernActionsStyle: CSSProperties = {
    display: 'flex',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 10,
  };

  return {
    settingsModernCardStyle,
    settingsModernDangerCardStyle,
    settingsModernHeaderStyle,
    settingsModernTitleBlockStyle,
    settingsModernTitleStyle,
    settingsModernDescriptionStyle,
    settingsModernPillRowStyle,
    settingsModernCalloutStyle,
    settingsModernToggleStyle,
    settingsModernToggleCopyStyle,
    settingsModernFieldCardStyle,
    settingsModernFieldLabelStyle,
    settingsModernFieldHintStyle,
    settingsModernActionsStyle,
  };
}
