import React, { useEffect, useMemo, useState } from 'react';
import { api } from '../../api.js';
import ModernSelect from '../../components/ModernSelect.js';
import ResponsiveFormGrid from '../../components/ResponsiveFormGrid.js';
import { useToast } from '../../components/Toast.js';
import { tr } from '../../i18n.js';
import { CHECKIN_PRESETS, createCheckinPreset, parseSiteCheckinConfig, resolveCheckinUrl, type CheckinPresetId, type CustomCheckinConfig } from '../../../server/shared/siteCheckin.js';

type Props = { site: { id: number; url: string; checkinConfig?: unknown | null }; onSave: (value: unknown | null) => Promise<void> };
type Account = { id: number; username?: string | null; status?: string; accessToken?: string; credentialMode?: string; siteId?: number; site?: { id: number; url?: string } };
const areaStyle: React.CSSProperties = { width: '100%', minHeight: 96, boxSizing: 'border-box', padding: 10, border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', color: 'var(--color-text-primary)', background: 'var(--color-bg-inset)', fontFamily: 'var(--font-mono)', fontSize: 12 };
const inputStyle: React.CSSProperties = { width: '100%', minWidth: 0, boxSizing: 'border-box', padding: '9px 11px', border: '1px solid var(--color-border)', borderRadius: 'var(--radius-sm)', color: 'var(--color-text-primary)', background: 'var(--color-bg-inset)' };

function cloneConfig(value: unknown): CustomCheckinConfig {
  const parsed = parseSiteCheckinConfig(value);
  return parsed?.mode === 'custom' ? structuredClone(parsed) : createCheckinPreset('panel');
}
function parseJsonRecord(value: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(value);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('请求正文必须是 JSON 对象');
  return parsed as Record<string, unknown>;
}

export default function SiteCheckinSettings({ site, onSave }: Props) {
  const toast = useToast();
  const [mode, setMode] = useState<'native' | 'disabled' | 'custom'>(() => {
    const parsed = parseSiteCheckinConfig(site.checkinConfig);
    return parsed?.mode ?? 'native';
  });
  const [config, setConfig] = useState<CustomCheckinConfig>(() => cloneConfig(site.checkinConfig));
  const [claimBodyText, setClaimBodyText] = useState(() => JSON.stringify(cloneConfig(site.checkinConfig).claimRequest.body ?? {}, null, 2));
  const [savedConfigAtLoad, setSavedConfigAtLoad] = useState(() => JSON.stringify(site.checkinConfig ?? null));
  const [preset, setPreset] = useState<CheckinPresetId>('panel');
  const [advanced, setAdvanced] = useState(false);
  const [advancedText, setAdvancedText] = useState('');
  const [bodyError, setBodyError] = useState('');
  const [accounts, setAccounts] = useState<Account[]>([]);
  const [accountId, setAccountId] = useState('');
  const [saving, setSaving] = useState(false);
  const [checking, setChecking] = useState(false);
  const [reading, setReading] = useState(false);
  const [status, setStatus] = useState<{ outcome?: string; message?: string } | null>(null);
  const accountOptions = useMemo(() => accounts.map((item) => ({ value: String(item.id), label: item.username ? `${item.username} · #${item.id}` : `#${item.id}` })), [accounts]);

  useEffect(() => {
    let active = true;
    api.getAccountsSnapshot({ refresh: true }).then((snapshot) => {
      if (!active) return;
      const matches = (snapshot.accounts || []).filter((item: Account) => (item.site?.id ?? item.siteId) === site.id && item.status !== 'expired' && item.status !== 'disabled');
      setAccounts(matches);
      setAccountId((current) => matches.some((item: Account) => String(item.id) === current) ? current : String(matches[0]?.id ?? ''));
    }).catch(() => { if (active) { setAccounts([]); setAccountId(''); } });
    return () => { active = false; };
  }, [site.id]);

  useEffect(() => {
    if (!advanced || mode !== 'custom') return;
    try { setAdvancedText(JSON.stringify(config, null, 2)); } catch { setAdvancedText(''); }
  }, [advanced, mode]);

  const updateConfig = (updater: (current: CustomCheckinConfig) => CustomCheckinConfig) => {
    setConfig((current) => {
      const next = updater(structuredClone(current));
      if (advanced) setAdvancedText(JSON.stringify(next, null, 2));
      return next;
    });
  };
  const applyPreset = (id: string) => {
    if (!CHECKIN_PRESETS.some((entry) => entry.id === id)) return;
    const next = createCheckinPreset(id as CheckinPresetId);
    setPreset(id as CheckinPresetId);
    setConfig(next);
    setClaimBodyText(JSON.stringify(next.claimRequest.body ?? {}, null, 2));
    setAdvancedText(JSON.stringify(next, null, 2));
    setMode('custom');
  };
  const configForSave = (): unknown | null => {
    if (mode === 'native') return null;
    if (mode === 'disabled') return { version: 1, mode: 'disabled' };
    const finalConfig = advanced ? parseSiteCheckinConfig(advancedText) : parseSiteCheckinConfig(config);
    if (finalConfig?.mode !== 'custom') throw new Error('签到配置必须是自定义 HTTP 签到');
    // Validate same-origin paths locally, without any network request.
    const withBody = !advanced && finalConfig.claimRequest.method === 'POST'
      ? { ...finalConfig, claimRequest: { ...finalConfig.claimRequest, body: claimBodyText.trim() ? parseJsonRecord(claimBodyText) : undefined } }
      : finalConfig;
    resolveCheckinUrl(site.url, withBody.claimRequest.path, withBody.timeZone);
    if (withBody.statusRequest) resolveCheckinUrl(site.url, withBody.statusRequest.path, withBody.timeZone);
    return withBody;
  };
  const hasUnsavedChanges = useMemo(() => {
    try { return JSON.stringify(configForSave() ?? null) !== savedConfigAtLoad; }
    catch { return true; }
  }, [mode, config, advanced, advancedText, claimBodyText, site.url, savedConfigAtLoad]);
  const handleSave = async () => {
    setSaving(true);
    setBodyError('');
    try {
      const next = configForSave();
      await onSave(next);
      setSavedConfigAtLoad(JSON.stringify(next ?? null));
    }
    catch (error) { toast.error(error instanceof Error ? error.message : tr('保存签到设置失败')); }
    finally { setSaving(false); }
  };
  const readStatus = async () => {
    if (hasUnsavedChanges) { toast.error(tr('请先保存签到设置，再读取已保存配置的状态')); return; }
    if (!accountId) { toast.error(tr('请选择已有网页会话的账号')); return; }
    setReading(true); setStatus(null);
    try { const result = await api.getSiteCheckinStatus(site.id, Number(accountId)); setStatus(result); }
    catch (error) { toast.error(error instanceof Error ? error.message : tr('读取签到状态失败')); }
    finally { setReading(false); }
  };
  const triggerClaim = async () => {
    if (hasUnsavedChanges) { toast.error(tr('请先保存签到设置，再执行已保存配置的签到')); return; }
    if (!accountId) { toast.error(tr('请选择已有网页会话的账号')); return; }
    if (!window.confirm(tr('这会向本站提交领取请求；如果本站允许提前领取，可能影响今日奖励。确认继续？'))) return;
    setChecking(true); setStatus(null);
    try {
      const result = await api.triggerCheckin(Number(accountId));
      setStatus(result);
      toast.success(result?.message || tr('签到任务已触发'));
    } catch (error) { toast.error(error instanceof Error ? error.message : tr('签到触发失败')); }
    finally { setChecking(false); }
  };
  const endpointOrigin = useMemo(() => {
    try { return new URL(site.url).origin; } catch { return site.url; }
  }, [site.url]);

  return (
    <section className="card" data-testid="site-checkin-settings" style={{ width: '100%', maxWidth: 960, minWidth: 0, margin: '0 auto', padding: 18, boxSizing: 'border-box' }}>
      <h3 style={{ margin: '0 0 8px' }}>{tr('签到设置')}</h3>
      <p style={{ marginTop: 0, color: 'var(--color-text-muted)', fontSize: 13 }}>{tr('配置保存在本站点；不包含账号令牌。保存不会调用上游接口。')}</p>
      <label style={{ display: 'grid', gap: 7, maxWidth: 520, marginBottom: 16 }}>
        <span>{tr('签到方式')}</span>
        <ModernSelect value={mode} onChange={(value) => setMode(value as typeof mode)} options={[
          { value: 'native', label: tr('跟随平台默认') },
          { value: 'custom', label: tr('自定义 HTTP 签到') },
          { value: 'disabled', label: tr('停用签到') },
        ]} placeholder={tr('签到方式')} />
      </label>
      {mode === 'native' ? <div className="info-tip">{tr('使用平台适配器现有签到行为；旧站点默认保持此设置。')}</div> : null}
      {mode === 'disabled' ? <div className="info-tip">{tr('站点级停用；不会调用平台原生签到或自定义接口。')}</div> : null}
      {mode === 'custom' ? <>
        <label style={{ display: 'grid', gap: 7, maxWidth: 640, marginBottom: 14 }}>
          <span>{tr('协议预设（可随后修改）')}</span>
          <ModernSelect value={preset} onChange={applyPreset} options={CHECKIN_PRESETS.map((item) => ({ value: item.id, label: tr(item.name) }))} placeholder={tr('选择签到协议预设')} />
        </label>
        <ResponsiveFormGrid columns={2}>
          <label style={{ display: 'grid', gap: 6, minWidth: 0 }}>
            <span>{tr('状态接口路径（GET）')}</span>
            <input style={inputStyle} value={config.statusRequest?.path ?? ''} placeholder="/api/checkin/status" onChange={(event) => updateConfig((value) => ({ ...value, statusRequest: event.target.value.trim() ? { ...value.statusRequest!, method: 'GET', path: event.target.value } : null }))} />
          </label>
          <label style={{ display: 'grid', gap: 6, minWidth: 0 }}>
            <span>{tr('领取接口路径')}</span>
            <input style={inputStyle} value={config.claimRequest.path} onChange={(event) => updateConfig((value) => ({ ...value, claimRequest: { ...value.claimRequest, path: event.target.value } }))} />
          </label>
          <label style={{ display: 'grid', gap: 6, minWidth: 0 }}>
            <span>{tr('领取请求方法')}</span>
            <ModernSelect value={config.claimRequest.method} onChange={(method) => updateConfig((value) => ({ ...value, claimRequest: { ...value.claimRequest, method: method as 'GET' | 'POST', ...(method === 'GET' ? { body: undefined } : {}) } }))} options={[{ value: 'POST', label: 'POST' }, { value: 'GET', label: 'GET' }]} />
          </label>
          <label style={{ display: 'grid', gap: 6, minWidth: 0 }}>
            <span>{tr('奖励单位')}</span>
            <ModernSelect value={config.reward.unit} onChange={(unit) => updateConfig((value) => ({ ...value, reward: { ...value.reward, unit: unit as typeof value.reward.unit } }))} options={[{ value: 'credit', label: tr('站点额度（只展示）') }, { value: 'USD', label: 'USD' }, { value: 'CNY', label: 'CNY' }]} />
          </label>
        </ResponsiveFormGrid>
        {config.claimRequest.method === 'POST' ? <label style={{ display: 'grid', gap: 7, marginTop: 14 }}>
          <span>{tr('POST JSON 正文（留空表示无正文）')}</span>
          <textarea style={areaStyle} value={claimBodyText} placeholder="{}" aria-invalid={!!bodyError} onChange={(event) => {
            const text = event.target.value;
            setClaimBodyText(text);
            try {
              const body = text.trim() ? parseJsonRecord(text) : undefined;
              setBodyError('');
              if (advanced) setAdvancedText(JSON.stringify({ ...config, claimRequest: { ...config.claimRequest, body } }, null, 2));
              else setConfig((current) => ({ ...current, claimRequest: { ...current.claimRequest, body } }));
            } catch (error) { setBodyError(error instanceof Error ? error.message : tr('JSON 正文格式无效')); }
          }} />
          {bodyError ? <small role="alert" style={{ color: 'var(--color-danger, #dc2626)' }}>{tr(bodyError)}</small> : null}
        </label> : null}
        <label style={{ display: 'grid', gap: 7, marginTop: 14 }}>
          <span>{tr('站点每日奖励归一化倍率（不确定时留空）')}</span>
          <input type="number" min="0.000001" step="any" style={{ ...inputStyle, maxWidth: 320 }} value={config.reward.multiplier ?? ''} onChange={(event) => {
            const number = Number(event.target.value);
            updateConfig((value) => ({ ...value, reward: { ...value.reward, multiplier: event.target.value === '' ? null : Number.isFinite(number) && number > 0 ? number : value.reward.multiplier } }));
          }} />
          <small style={{ color: 'var(--color-text-muted)' }}>{tr('留空：奖励只显示原始单位，不计入统一收益。')}</small>
        </label>
        <label style={{ display: 'grid', gap: 7, marginTop: 14 }}>
          <span>{tr('自动签到计划')}</span>
          <ModernSelect value={config.schedule.mode} onChange={(value) => updateConfig((current) => ({ ...current, schedule: value === 'inherit' ? { mode: 'inherit' } : { mode: 'daily', at: '23:59', timeZone: current.timeZone } }))} options={[{ value: 'inherit', label: tr('跟随全局计划') }, { value: 'daily', label: tr('本站每日指定时间') }]} />
        </label>
        {config.schedule.mode === 'daily' ? <ResponsiveFormGrid columns={2}>
          <label style={{ display: 'grid', gap: 6 }}><span>{tr('每日执行时间')}</span><input type="time" style={inputStyle} value={config.schedule.at} onChange={(event) => updateConfig((value) => value.schedule.mode === 'daily' ? { ...value, schedule: { ...value.schedule, at: event.target.value } } : value)} /></label>
          <label style={{ display: 'grid', gap: 6 }}><span>{tr('时区（IANA）')}</span><input style={inputStyle} value={config.schedule.timeZone} onChange={(event) => updateConfig((value) => value.schedule.mode === 'daily' ? { ...value, schedule: { ...value.schedule, timeZone: event.target.value }, timeZone: event.target.value } : value)} /></label>
        </ResponsiveFormGrid> : null}
        <button className="btn btn-ghost btn-outline" type="button" style={{ marginTop: 14 }} onClick={() => setAdvanced((value) => !value)}>{advanced ? tr('收起高级 JSON 配置') : tr('高级 JSON 配置')}</button>
        {advanced ? <label style={{ display: 'grid', gap: 7, marginTop: 10 }}><span>{tr('规则仅允许 JSON 字段映射与固定运算符；不执行脚本。')}</span><textarea style={{ ...areaStyle, minHeight: 240 }} value={advancedText} onChange={(event) => setAdvancedText(event.target.value)} spellCheck={false} /></label> : null}
        <div className="info-tip" style={{ marginTop: 14, overflowWrap: 'anywhere' }}>
          {tr('请求将使用本账号网页会话，并限制在站点同源地址；默认拒绝重定向。')}
          <div style={{ fontFamily: 'var(--font-mono)', marginTop: 5 }}>{tr('站点源')}：{endpointOrigin}</div>
        </div>
      </> : null}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 18 }}>
        <button className="btn btn-primary" type="button" disabled={saving} onClick={() => { void handleSave(); }}>{saving ? tr('保存中...') : tr('保存签到设置')}</button>
      </div>
      <hr style={{ border: 0, borderTop: '1px solid var(--color-border)', margin: '20px 0' }} />
      <h4 style={{ margin: '0 0 6px' }}>{tr('手动检查与执行')}</h4>
      <p style={{ color: 'var(--color-text-muted)', fontSize: 12 }}>{tr('请选择此站点已有账号。读取状态是只读操作；立即签到会向本站提交领取请求。')}</p>
      {hasUnsavedChanges ? <div className="info-tip" role="status" style={{ marginBottom: 10 }}>{tr('设置有未保存更改；先保存，避免使用旧配置执行检查或签到。')}</div> : null}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10, maxWidth: 620 }}>
        <ModernSelect value={accountId} onChange={setAccountId} options={accountOptions} placeholder={tr('选择签到账号')} emptyLabel={tr('本站没有可用于签到的网页会话')} />
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
          <button className="btn btn-ghost btn-outline" type="button" disabled={reading || !accountId || mode !== 'custom' || hasUnsavedChanges} onClick={() => { void readStatus(); }}>{reading ? tr('读取中...') : tr('仅读取签到状态')}</button>
          <button className="btn btn-primary" type="button" disabled={checking || !accountId || mode !== 'custom' || hasUnsavedChanges} onClick={() => { void triggerClaim(); }}>{checking ? tr('签到中...') : tr('立即签到')}</button>
        </div>
        {accounts.length === 0 ? <small style={{ color: 'var(--color-text-muted)' }}>{tr('该站点尚无可用的网页登录会话；API Key 不能用于站点管理签到。')}</small> : null}
        {status ? <div role="status" className="info-tip" style={{ overflowWrap: 'anywhere' }}>{tr('结果')}：{tr(status.outcome || '未知')} · {status.message}</div> : null}
      </div>
    </section>
  );
}
