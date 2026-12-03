import { useEffect, useRef, useState } from 'react';
import { api, type SiteCheckinPreset } from '../../api.js';
import { checkinDetectionLabels, type CheckinDetection } from '../../../shared/checkinDetection.js';
import { formatDateTimeLocal } from '../helpers/checkinLogTime.js';

type Props = {
  siteId: number;
  detection?: CheckinDetection | null;
  presets: SiteCheckinPreset[];
  disabled: boolean;
  onDetected: (result: CheckinDetection) => void;
};

export default function CheckinDetectionPanel({ siteId, detection, presets, disabled, onDetected }: Props) {
  const [latest, setLatest] = useState<CheckinDetection | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const generation = useRef(0);
  useEffect(() => {
    generation.current++;
    setLatest(null);
    setError('');
    setBusy(false);
    return () => { generation.current++; };
  }, [siteId, disabled]);
  const result = latest ?? detection;
  const label = (id: string) => presets.find((preset) => preset.id === id)?.label ?? id;
  async function detect() {
    if (busy || disabled) return;
    const current = ++generation.current;
    setBusy(true);
    setError('');
    try {
      const value = await api.detectSiteCheckin(siteId);
      onDetected(value);
      if (current !== generation.current) return;
      setLatest(value);
    } catch (cause) {
      if (current === generation.current) {
        const message = cause instanceof Error ? cause.message.trim() : '';
        setError(message || '签到检测请求失败，请稍后重试');
      }
    } finally {
      if (current === generation.current) setBusy(false);
    }
  }
  return (
    <div style={{ fontSize: 12, lineHeight: 1.6 }}>
      <div role="status">
        {result ? checkinDetectionLabels[result.state] : '尚未检测签到预设'}
        {result?.state === 'matched' && <div>匹配预设：{label(result.presetId)}</div>}
        {result?.state === 'ambiguous' && <div>候选预设：{result.candidates.map(label).join('、')}</div>}
        {result && <div>检测时间：<time dateTime={result.detectedAt}>{formatDateTimeLocal(result.detectedAt)}</time></div>}
      </div>
      {error && <div role="alert" style={{ color: 'var(--color-danger)' }}>{error}</div>}
      <button type="button" className="btn btn-ghost" style={{ padding: '6px 10px', fontSize: 12, marginTop: 8 }} disabled={disabled || busy} onClick={detect}>
        {busy ? '检测中…' : '重新检测'}
      </button>
      {disabled && <div>请先保存站点地址及平台，并启用站点后再检测。</div>}
    </div>
  );
}
