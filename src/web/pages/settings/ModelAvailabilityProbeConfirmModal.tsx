import CenteredModal from '../../components/CenteredModal.js';

type ModelAvailabilityProbeConfirmModalProps = {
  open: boolean;
  confirmText: string;
  confirmationInput: string;
  saving: boolean;
  onConfirmationInputChange: (value: string) => void;
  onClose: () => void;
  onConfirm: () => void;
};

export default function ModelAvailabilityProbeConfirmModal({
  open,
  confirmText,
  confirmationInput,
  saving,
  onConfirmationInputChange,
  onClose,
  onConfirm,
}: ModelAvailabilityProbeConfirmModalProps) {
  const canConfirm = confirmationInput.trim() === confirmText;

  return (
    <CenteredModal
      open={open}
      onClose={onClose}
      title="确认开启批量测活"
      maxWidth={760}
      fullWidth={false}
      danger
      describeByBody
      busy={saving}
      closeOnBackdrop={!saving}
      showCloseButton={false}
      bodyStyle={{ display: 'flex', flexDirection: 'column', gap: 12 }}
      footer={(
        <>
          <button onClick={onClose} disabled={saving} className="btn btn-ghost">取消</button>
          <button onClick={onConfirm} disabled={saving || !canConfirm} className="btn btn-danger">
            {saving
              ? <><span className="spinner spinner-sm" style={{ borderTopColor: 'white', borderColor: 'rgba(255,255,255,0.3)' }} /> 确认开启中...</>
              : '确认开启批量测活'}
          </button>
        </>
      )}
    >
      <div style={{ padding: 12, borderRadius: 'var(--radius-sm)', background: 'var(--color-danger-soft)', color: 'var(--color-danger)', fontSize: 12, lineHeight: 1.8 }}>
        开启后，metapi 会在后台对活跃账号模型做最小化探测请求。这可能被部分中转站视为批量测活或异常行为，请务必先确认你的中转站明确允许此类探测。
      </div>
      <div style={{ fontSize: 13, color: 'var(--color-text-secondary)', lineHeight: 1.9 }}>
        请手动输入以下整句后再开启：
      </div>
      <div
        style={{
          padding: 12,
          borderRadius: 'var(--radius-sm)',
          border: '1px solid var(--color-border-light)',
          background: 'var(--color-bg)',
          color: 'var(--color-text-primary)',
          fontSize: 13,
          lineHeight: 1.8,
        }}
      >
        {confirmText}
      </div>
      <textarea
        value={confirmationInput}
        onChange={(e) => onConfirmationInputChange(e.target.value)}
        placeholder="请输入上方确认语句"
        spellCheck={false}
        style={{
          width: '100%',
          minHeight: 96,
          padding: '10px 14px',
          border: '1px solid var(--color-border)',
          borderRadius: 'var(--radius-sm)',
          fontSize: 13,
          outline: 'none',
          resize: 'vertical',
          background: 'var(--color-bg)',
          color: 'var(--color-text-primary)',
        }}
      />
    </CenteredModal>
  );
}
