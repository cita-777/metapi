/**
 * Settings → Privacy masking: an isolated card.
 *
 * The engine, settings row and preview API live on the server; this component
 * owns the form. All copy goes through tr() with a supplemental English entry.
 * Values are only what leave the box — the originals stay in memory there.
 */
import { useEffect, useState } from 'react';
import { api } from '../../api.js';
import { useToast } from '../../components/Toast.js';
import { tr } from '../../i18n.js';

export type RedactionRuleDraft = { kind: string; prefix: string; regex: string };

export type RedactionSettingsDraft = {
  enabled: boolean;
  redact: boolean;
  redactPersonal: boolean;
  redactKinds: Record<string, boolean>;
  redactWords: string[];
  redactWordsAnyCase: boolean;
  redactRules: RedactionRuleDraft[];
  redactActions: Record<string, string>;
  redactAllow: string[];
  redactShape: boolean;
};

export function emptyRedactionDraft(): RedactionSettingsDraft {
  return {
    enabled: false,
    redact: false,
    redactPersonal: false,
    redactKinds: {},
    redactWords: [],
    redactWordsAnyCase: false,
    redactRules: [],
    redactActions: {},
    redactAllow: [],
    redactShape: false,
  };
}

/** The copy kept in sync with the server's Categories (id → label and default). */
export const REDACTION_CATEGORIES = [
  {
    id: 'ssn',
    label: '社会保障号',
    on: true,
  },
  {
    id: 'passport',
    label: '护照号',
    on: true,
  },
  {
    id: 'iban',
    label: 'IBAN 银行账号',
    on: true,
  },
  {
    id: 'birthday',
    label: '生日',
    on: true,
  },
  {
    id: 'mac',
    label: 'MAC 地址',
    on: true,
  },
  {
    id: 'serial',
    label: '序列号',
    on: true,
  },
  {
    id: 'home',
    label: '主目录用户名',
    on: false,
  },
  {
    id: 'userhost',
    label: '登录用户与主机',
    on: false,
  },
  {
    id: 'ip',
    label: '公网 IP',
    on: false,
  },
  {
    id: 'bucket',
    label: '云存储桶',
    on: false,
  },
] as const;

export const REDACTION_KIND_ACTIONS = [
  {
    kind: 'EMAIL',
    label: '邮箱',
  },
  {
    kind: 'PHONE',
    label: '手机号',
  },
  {
    kind: 'API_KEY',
    label: 'API 密钥',
  },
  {
    kind: 'SECRET',
    label: '密码/令牌',
  },
  {
    kind: 'BANK_CARD',
    label: '银行卡',
  },
  {
    kind: 'ID_CARD',
    label: '证件号',
  },
] as const;

type PreviewHit = { kind: string; by: string; action: string; head: string; len: number };

type Props = {
  settings: RedactionSettingsDraft;
  setSettings: (next: RedactionSettingsDraft) => void;
  onSave: (settings: RedactionSettingsDraft) => Promise<void>;
  saving: boolean;
  disabled?: boolean;
};

const cardStyle: React.CSSProperties = {
  background: 'var(--color-surface, #fff)',
  border: '1px solid var(--color-border, #e5e7eb)',
  borderRadius: 12,
};

const inputStyle: React.CSSProperties = {
  background: 'var(--color-bg, #fff)',
  border: '1px solid var(--color-border, #d1d5db)',
  borderRadius: 6,
  color: 'var(--color-text, #111827)',
  padding: '6px 8px',
  fontSize: 13,
};

const labelStyle: React.CSSProperties = {
  display: 'flex',
  alignItems: 'center',
  gap: 8,
  fontSize: 13,
  cursor: 'pointer',
};

const sectionTitleStyle: React.CSSProperties = {
  fontSize: 13,
  fontWeight: 600,
  marginBottom: 8,
};

const previewPaneStyle: React.CSSProperties = {
  whiteSpace: 'pre-wrap',
  wordBreak: 'break-all',
  fontSize: 12,
  margin: 0,
  padding: 10,
  borderRadius: 8,
  minHeight: 56,
  maxHeight: 220,
  overflow: 'auto',
  background: 'var(--color-bg-subtle, rgba(0,0,0,0.04))',
  border: '1px solid var(--color-border, #e5e7eb)',
};

function lines(value: string): string[] {
  return value.split('\n').map((line) => line.trim()).filter(Boolean);
}

function draftList(values: string[]): string {
  return values.join('\n');
}

export default function RedactionSettingsCard({ settings, setSettings, onSave, saving, disabled }: Props) {
  const toast = useToast();
  const [previewText, setPreviewText] = useState('key: sk-proj-abcdEFGH1234ijklMNOP5678qrst\nmail: alice.wong@acme-corp.cn');
  const [preview, setPreview] = useState<{ input: string; out: string; hits: PreviewHit[] } | null>(null);
  const [previewing, setPreviewing] = useState(false);

  useEffect(() => {
    if (!settings.enabled
      || (!settings.redact && !settings.redactPersonal
        && settings.redactWords.length === 0 && settings.redactRules.length === 0)) {
      setPreview(null);
    }
  }, [settings.enabled, settings.redact, settings.redactPersonal, settings.redactWords.length, settings.redactRules.length]);

  const patch = (part: Partial<RedactionSettingsDraft>) => setSettings({ ...settings, ...part });

  const tryPreview = async () => {
    if (!previewText.trim()) return;
    setPreviewing(true);
    try {
      const res = await api.previewRedaction({ text: previewText, settings });
      setPreview({ input: previewText, out: String(res?.out ?? ''), hits: (res?.hits ?? []) as PreviewHit[] });
    } catch (err) {
      toast.error(err instanceof Error ? err.message : tr('预览失败'));
    } finally {
      setPreviewing(false);
    }
  };

  return (
    <div className="card animate-slide-up" style={{ ...cardStyle, padding: 20, opacity: settings.enabled ? 1 : 0.75 }} data-settings-card="privacy-redaction">
      <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 6 }}>{tr('隐私脱敏')}</div>
      <div style={{ fontSize: 12, color: 'var(--color-text-muted)', lineHeight: 1.6, marginBottom: 14 }}>
        {tr('开启后，请求离开网关前会把密钥、个人信息和自定义词换成占位符，回复里的占位符再换回原值。原值只留在内存里，不写日志、不落库。默认关闭。')}
      </div>
      {disabled && (
        <div style={{ fontSize: 12, color: 'var(--color-warning)', marginBottom: 12 }}>
          {tr('通过公网隧道时不允许修改安全设置。')}
        </div>
      )}

      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 16, marginBottom: 14 }}>
        <label style={{ ...labelStyle, fontWeight: 600 }}>
          <input
            type="checkbox"
            disabled={disabled}
            checked={settings.enabled}
            onChange={(e) => patch({ enabled: e.target.checked })}
          />{tr('启用隐私脱敏（总开关）')}
        </label>
        <label style={labelStyle}>
          <input
            type="checkbox"
            disabled={disabled || !settings.enabled}
            checked={settings.redact}
            onChange={(e) => patch({ redact: e.target.checked })}
          />{tr('脱敏密钥')}
        </label>
        <label style={labelStyle}>
          <input
            type="checkbox"
            disabled={disabled || !settings.enabled}
            checked={settings.redactPersonal}
            onChange={(e) => patch({ redactPersonal: e.target.checked })}
          />{tr('脱敏个人信息')}
        </label>
        <label style={labelStyle}>
          <input
            type="checkbox"
            disabled={disabled}
            checked={settings.redactShape}
            onChange={(e) => patch({ redactShape: e.target.checked })}
          />{tr('密钥用同形假值（不显示占位符）')}
        </label>
        <label style={labelStyle}>
          <input
            type="checkbox"
            disabled={disabled}
            checked={settings.redactWordsAnyCase}
            onChange={(e) => patch({ redactWordsAnyCase: e.target.checked })}
          />{tr('自定义词忽略大小写')}
        </label>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 320px), 1fr))', gap: 16, marginBottom: 14 }}>
        <div>
          <div style={sectionTitleStyle}>{tr('细分类别（在「脱敏个人信息」开启时生效）')}</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 8 }}>
            {REDACTION_CATEGORIES.map((category) => (
              <label key={category.id} style={labelStyle}>
                <input
                  type="checkbox"
                  disabled={disabled}
                  checked={settings.redactKinds[category.id] ?? category.on}
                  onChange={(e) => patch({
                    redactKinds: { ...settings.redactKinds, [category.id]: e.target.checked },
                  })}
                />{tr(category.label)}
              </label>
            ))}
          </div>
        </div>
        <div>
          <div style={sectionTitleStyle}>{tr('找到值后做什么（默认脱敏）')}</div>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(190px, 1fr))', gap: 8 }}>
            {REDACTION_KIND_ACTIONS.map((item) => (
              <label key={item.kind} style={{ ...labelStyle, justifyContent: 'space-between', gap: 8 }}>
                <span>{tr(item.label)}</span>
                <select
                  style={{ ...inputStyle, flex: '0 0 auto', maxWidth: 150 }}
                  disabled={disabled}
                  value={settings.redactActions[item.kind] ?? 'mask'}
                  onChange={(e) => {
                    const next = { ...settings.redactActions };
                    if (e.target.value === 'mask') delete next[item.kind];
                    else next[item.kind] = e.target.value;
                    patch({ redactActions: next });
                  }}
                >
                  <option value="mask">{tr('脱敏')}</option>
                  <option value="warn">{tr('只提醒（原样发出）')}</option>
                  <option value="block">{tr('拦截请求')}</option>
                </select>
              </label>
            ))}
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 14, marginBottom: 14 }}>
        <label style={{ display: 'block', fontSize: 13 }}>
          {tr('自定义词（每行一个）')}
          <textarea
            rows={3}
            placeholder={tr('例如：内部项目名\nacme_sk_')}
            style={{ ...inputStyle, width: '100%', minHeight: 56, marginTop: 6, resize: 'vertical' }}
            disabled={disabled}
            value={draftList(settings.redactWords)}
            onChange={(e) => patch({ redactWords: lines(e.target.value) })}
          />
        </label>
        <label style={{ display: 'block', fontSize: 13 }}>
          {tr('从不脱敏（每行一个，原样放出）')}
          <textarea
            rows={3}
            placeholder={tr('例如：localhost\n127.0.0.1')}
            style={{ ...inputStyle, width: '100%', minHeight: 56, marginTop: 6, resize: 'vertical' }}
            disabled={disabled}
            value={draftList(settings.redactAllow)}
            onChange={(e) => patch({ redactAllow: lines(e.target.value) })}
          />
        </label>
      </div>

      <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>{tr('自定义规则（最多 32 条，前缀或正则二选一）')}</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginBottom: 14 }}>
        {settings.redactRules.map((rule, index) => (
          <div key={index} style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              style={{ ...inputStyle, width: 120 }}
              disabled={disabled}
              placeholder={tr('类型名')}
              value={rule.kind}
              onChange={(e) => {
                const next = [...settings.redactRules];
                next[index] = { ...rule, kind: e.target.value };
                patch({ redactRules: next });
              }}
            />
            <input
              style={{ ...inputStyle, flex: 1, minWidth: 160 }}
              disabled={disabled}
              placeholder={tr('前缀，例如 acme_sk_')}
              value={rule.prefix}
              onChange={(e) => {
                const next = [...settings.redactRules];
                next[index] = { ...rule, prefix: e.target.value, regex: '' };
                patch({ redactRules: next });
              }}
            />
            <input
              style={{ ...inputStyle, flex: 1, minWidth: 160 }}
              disabled={disabled}
              placeholder={tr('或正则表达式')}
              value={rule.regex}
              onChange={(e) => {
                const next = [...settings.redactRules];
                next[index] = { ...rule, regex: e.target.value, prefix: '' };
                patch({ redactRules: next });
              }}
            />
            <button
              type="button"
              className="btn btn-secondary"
              disabled={disabled}
              onClick={() => patch({ redactRules: settings.redactRules.filter((_, i) => i !== index) })}
            >{tr('删除')}</button>
          </div>
        ))}
        <button
          type="button"
          className="btn btn-secondary"
          disabled={disabled || settings.redactRules.length >= 32}
          onClick={() => patch({ redactRules: [...settings.redactRules, { kind: '', prefix: '', regex: '' }] })}
        >{tr('添加规则')}</button>
      </div>

      <div style={{ borderTop: '1px solid var(--color-border, #eee)', marginTop: 4, paddingTop: 14 }}>
        <div style={sectionTitleStyle}>{tr('试一试')}</div>
        <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginBottom: 8, lineHeight: 1.5 }}>
          {tr('粘贴一段文本，看看按当前设置厂商会收到什么。预览不会记住任何值。')}
        </div>
        <textarea
          style={{ ...inputStyle, width: '100%', minHeight: 64, resize: 'vertical', fontFamily: 'var(--font-mono)' }}
          value={previewText}
          onChange={(e) => setPreviewText(e.target.value)}
        />
        <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
          <button type="button" className="btn btn-secondary" disabled={previewing} onClick={tryPreview}>
            {previewing ? tr('预览中...') : tr('预览脱敏结果')}
          </button>
          <button type="button" className="btn btn-primary" disabled={disabled || saving} onClick={() => onSave(settings)}>
            {saving ? tr('保存中...') : tr('保存隐私脱敏设置')}
          </button>
        </div>
        <div style={{ fontSize: 12, color: 'var(--color-text-muted)', marginTop: 8, lineHeight: 1.55 }}>
          {tr('提示：example.com / example.org / example.net 等保留示例域名不会脱敏；请用普通域名测试个人信息。')}
        </div>
        {!settings.enabled && (
          <div style={{ fontSize: 12, color: 'var(--color-warning)', marginTop: 6, lineHeight: 1.55 }}>
            {tr('总开关未开启：预览会原样显示，因为真实请求也不会脱敏。开启总开关后再试。')}
          </div>
        )}
        {settings.enabled && !settings.redact && !settings.redactPersonal
          && settings.redactWords.length === 0 && settings.redactRules.length === 0 && (
          <div style={{ fontSize: 12, color: 'var(--color-warning)', marginTop: 6, lineHeight: 1.55 }}>
            {tr('当前没有启用任何脱敏项（密钥、个人信息、自定义词/规则都为空），预览不会改变内容。')}
          </div>
        )}
        {preview && (
          <div style={{ marginTop: 12 }}>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(min(100%, 300px), 1fr))', gap: 12 }}>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6 }}>{tr('你输入的内容')}</div>
                <pre style={previewPaneStyle}>{preview.input}</pre>
              </div>
              <div>
                <div style={{ fontSize: 12, fontWeight: 600, marginBottom: 6, color: 'var(--color-primary)' }}>{tr('厂商会收到（脱敏后）')}</div>
                <pre style={{ ...previewPaneStyle, borderColor: 'var(--color-primary)' }}>{preview.out}</pre>
              </div>
            </div>
            <div style={{ fontSize: 12, marginTop: 10 }}>
              {tr('找到 %n 处：').replace('%n', String(preview.hits.length))}
            </div>
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6, marginTop: 6 }}>
              {preview.hits.map((hit, i) => (
                <span key={i} style={{ fontSize: 11, padding: '2px 6px', borderRadius: 999, border: '1px solid var(--color-border, #ccc)' }}>
                  {hit.kind} · {hit.action || tr('脱敏')} · {hit.len}
                </span>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

/** The runtime payload's redaction object as the form's shape, defaults filled. */
export function normalizeRedactionDraft(value: unknown): RedactionSettingsDraft {
  const base = emptyRedactionDraft();
  if (!value || typeof value !== 'object' || Array.isArray(value)) return base;
  const raw = value as Record<string, unknown>;
  const bool = (v: unknown, fallback: boolean) => (typeof v === 'boolean' ? v : fallback);
  const strings = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
  const kinds: Record<string, boolean> = {};
  if (raw.redactKinds && typeof raw.redactKinds === 'object' && !Array.isArray(raw.redactKinds)) {
    for (const [k, v] of Object.entries(raw.redactKinds as Record<string, unknown>)) {
      if (typeof v === 'boolean') kinds[k] = v;
    }
  }
  const actions: Record<string, string> = {};
  if (raw.redactActions && typeof raw.redactActions === 'object' && !Array.isArray(raw.redactActions)) {
    for (const [k, v] of Object.entries(raw.redactActions as Record<string, unknown>)) {
      if (typeof v === 'string') actions[k] = v;
    }
  }
  const rules = Array.isArray(raw.redactRules)
    ? (raw.redactRules as Array<Record<string, unknown>>)
      .filter((r) => r && typeof r === 'object')
      .map((r) => ({
        kind: typeof r.kind === 'string' ? r.kind : '',
        prefix: typeof r.prefix === 'string' ? r.prefix : '',
        regex: typeof r.regex === 'string' ? r.regex : '',
      }))
    : [];
  return {
    enabled: bool(raw.enabled, base.enabled),
    redact: bool(raw.redact, base.redact),
    redactPersonal: bool(raw.redactPersonal, base.redactPersonal),
    redactKinds: kinds,
    redactWords: strings(raw.redactWords),
    redactWordsAnyCase: bool(raw.redactWordsAnyCase, base.redactWordsAnyCase),
    redactRules: rules,
    redactActions: actions,
    redactAllow: strings(raw.redactAllow),
    redactShape: bool(raw.redactShape, base.redactShape),
  };
}
