import React, { useEffect, useId } from 'react';
import { createPortal } from 'react-dom';
import { useAnimatedVisibility } from './useAnimatedVisibility.js';
import { useOverlayLifecycle } from './useOverlayLifecycle.js';

type CenteredModalProps = {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  children: React.ReactNode;
  footer?: React.ReactNode;
  maxWidth?: number;
  fullWidth?: boolean;
  danger?: boolean;
  describeByBody?: boolean;
  busy?: boolean;
  bodyStyle?: React.CSSProperties;
  closeOnBackdrop?: boolean;
  closeOnEscape?: boolean;
  showCloseButton?: boolean;
};

export default function CenteredModal({
  open,
  onClose,
  title,
  children,
  footer,
  maxWidth = 860,
  fullWidth = true,
  danger = false,
  describeByBody = false,
  busy,
  bodyStyle,
  closeOnBackdrop = false,
  closeOnEscape = false,
  showCloseButton = true,
}: CenteredModalProps) {
  const presence = useAnimatedVisibility(open, 220);
  const canUsePortal = typeof document !== 'undefined'
    && !!document.body
    && typeof document.body.appendChild === 'function'
    && typeof document.body.removeChild === 'function';

  const titleId = useId();
  const bodyId = describeByBody ? `${titleId}-body` : undefined;
  const panelRef = useOverlayLifecycle(open && canUsePortal && presence.shouldRender);

  useEffect(() => {
    if (!open || !closeOnEscape || !canUsePortal) return;
    const handleKeydown = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', handleKeydown);
    return () => {
      document.removeEventListener('keydown', handleKeydown);
    };
  }, [canUsePortal, closeOnEscape, open, onClose]);

  if (!presence.shouldRender) return null;

  const modal = (
    <div
      className={`modal-backdrop ${presence.isVisible ? '' : 'is-closing'}`.trim()}
      onClick={closeOnBackdrop ? onClose : undefined}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={bodyId}
        aria-busy={busy}
        tabIndex={-1}
        inert={!open}
        className={`modal-content ${presence.isVisible ? '' : 'is-closing'}`.trim()}
        style={{
          width: fullWidth ? '100%' : undefined,
          maxWidth,
          border: danger ? '1px solid color-mix(in srgb, var(--color-danger) 35%, var(--color-border))' : undefined,
        }}
        onClick={(event) => event.stopPropagation()}
      >
        <div className="modal-header" style={danger ? { color: 'var(--color-danger)' } : undefined}>
          <div className="modal-title" id={titleId}>{title}</div>
          {showCloseButton ? (
            <button
              type="button"
              className="modal-close-button"
              onClick={onClose}
              aria-label="关闭弹框"
            >
              ×
            </button>
          ) : null}
        </div>
        <div id={bodyId} className="modal-body" style={bodyStyle}>
          {children}
        </div>
        {footer ? <div className="modal-footer">{footer}</div> : null}
      </div>
    </div>
  );

  return canUsePortal ? createPortal(modal, document.body) : modal;
}
