import { useEffect, useRef, useState, useSyncExternalStore, type ComponentType, type InputHTMLAttributes, type ReactNode } from 'react';
import type { OpenRouterKey, OpenRouterKeyAction, OpenRouterKeyScope } from '../../shared/managementResources.js';
import { getAuthSession, subscribeAuthSession } from '../authSession.js';
import { api, ApiError } from '../api.js';
import { formatDateTimeLocal, formatUsd } from '../domain/displayFormat.js';
import { formatMessage, tr, useOptionalI18n } from '../i18n.js';
import { isRecord } from '../valueHelpers.js';
import { useAsyncResource } from './useAsyncResource.js';
import './openRouterKeys.css';

type Connection = OpenRouterKeyScope & { label: string };
export type KeyActionProps = {
  children: ReactNode;
  disabled?: boolean;
  active?: boolean;
  danger?: boolean;
  onClick: () => void;
};
type Controls = {
  Action: ComponentType<KeyActionProps>;
  Input: ComponentType<InputHTMLAttributes<HTMLInputElement>>;
};
type Props = Controls & {
  connections: Connection[];
  preferred?: number;
  localSync: ReturnType<typeof useOpenRouterKeySync>;
  renderChoice: (props: {
    options: { value: string; label: string }[];
    value: string;
    onChange: (value: string) => void;
    disabled: boolean;
  }) => ReactNode;
};

const pageSize = 8;
const resetLabels: Record<string, string> = { daily: '每天重置', weekly: '每周重置', monthly: '每月重置' };
type Edit = { ref: string; mode: 'limit' | 'use' | 'delete'; value: string; unlimited?: boolean };

// 恢复标记由令牌页持有，关闭后重新打开同一连接也能在首次读回时刷新本地列表。
export function useOpenRouterKeySync(reload: () => void) {
  const pending = useRef(new Set<string>());
  return {
    afterWrite(identity: string, failed: boolean) {
      if (failed) pending.current.add(identity);
      reload();
    },
    readInterrupted(identity: string) {
      pending.current.add(identity);
    },
    afterRead(identity: string, localChanged: boolean) {
      const recovered = pending.current.delete(identity);
      if (recovered || localChanged) reload();
    },
  };
}

export function OpenRouterKeys({ connections, preferred, renderChoice, ...props }: Props) {
  // 记录打开列表时的身份。外层刷新或换绑不替换正在操作的连接代次。
  const session = useSyncExternalStore(subscribeAuthSession, getAuthSession, getAuthSession);
  const [generation] = useState(session.generation);
  const [choices] = useState(connections);
  const [target, setTarget] = useState(() => choices.find((row) => row.accountId === preferred) ?? choices[0]);
  const [saving, setSaving] = useState(false);
  if (!target || generation !== session.generation) return null;
  const { label, ...scope } = target;
  return (
    <div className="upstream-keys">
      {choices.length > 1 ? renderChoice({
        options: choices.map((row) => ({ value: String(row.accountId), label: row.label })),
        value: String(scope.accountId), disabled: saving,
        onChange: (value) => setTarget(choices.find((row) => row.accountId === Number(value)) ?? target),
      }) : <strong translate="no">{label}</strong>}
      <KeyList key={target.accountId} {...props} scope={scope} saving={saving} setSaving={setSaving} />
    </div>
  );
}

function KeyList({ scope, saving, setSaving, Action, Input, localSync }: Controls & {
  scope: OpenRouterKeyScope; saving: boolean; setSaving: (value: boolean) => void; localSync: Props['localSync'];
}) {
  const t = useOptionalI18n()?.t ?? tr;
  const identity = [scope.siteId, scope.accountId, scope.expectedIdentityRevision].join(':');
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const [edit, setEdit] = useState<Edit | null>(null);
  const [changed, setChanged] = useState<OpenRouterKey[] | null>(null);
  const [error, setError] = useState<{ message: string; refreshRequired: boolean } | null>(null);
  const [notice, setNotice] = useState('');

  // 关闭弹窗只停止更新这份界面。已提交的写入仍等回执，并通知外层重新读令牌。
  const activeWrite = useRef(false);
  useEffect(() => () => { activeWrite.current = false; }, []);
  const list = useAsyncResource(async (signal) => {
    // 服务端可能已经停用本地令牌。取消时立即标记，迟到的回执不能影响下一次读取。
    const interrupted = () => localSync.readInterrupted(identity);
    signal.addEventListener('abort', interrupted, { once: true });
    try {
      const result = await api.accountTokens.openRouter({ ...scope, action: 'list' }, { signal });
      if (!('items' in result)) throw new Error('OpenRouter 返回的数据格式无效');
      if (!signal.aborted) {
        localSync.afterRead(identity, result.localChanged);
        setError(null);
      }
      return result.items;
    } catch (cause) {
      if (!signal.aborted) interrupted();
      throw cause;
    } finally {
      signal.removeEventListener('abort', interrupted);
    }
  });
  const keys = changed ?? list.data ?? [];
  const filtered = keys.filter((item) => (item.name + ' ' + item.label).toLowerCase().includes(query.trim().toLowerCase()));
  const pages = Math.max(1, Math.ceil(filtered.length / pageSize));
  const current = Math.min(page, pages - 1);
  const blocked = saving || !!error?.refreshRequired || list.loading || !!list.error;
  const refresh = () => {
    setEdit(null);
    setChanged(null);
    setNotice('');
    void list.reload();
  };
  const submit = async (action: Exclude<OpenRouterKeyAction, { action: 'list' }>) => {
    if (activeWrite.current || blocked) return;
    activeWrite.current = true;
    setSaving(true);
    setError(null);
    setNotice('');
    let failed = false;
    try {
      const result = await api.accountTokens.openRouter({ ...scope, ...action });
      if (!activeWrite.current || !('item' in result)) return;
      const { item } = result;
      setChanged(keys.flatMap((key) => key.ref !== action.ref ? [key] : item ? [item] : []));
      setEdit(null);
      setNotice(result.warning || (result.missing ? '上游 Key 已不存在' : !item ? '已删除上游 Key'
        : action.action === 'use' ? '模型 Key 已保存' : '上游 Key 已更新'));
    } catch (cause) {
      failed = true;
      if (!activeWrite.current) return;
      const reason = cause instanceof ApiError && isRecord(cause.payload) ? cause.payload.reason : undefined;
      const uncertain = !(cause instanceof ApiError) || reason === 'unconfirmed';
      const message = uncertain ? '结果未确认，请刷新列表核对' : cause.message;
      const refreshRequired = uncertain || reason === 'refresh_required';
      setError({ message, refreshRequired });
      if (refreshRequired || action.action === 'use') setEdit(null);
    } finally {
      if (activeWrite.current) {
        activeWrite.current = false;
        setSaving(false);
      }
      localSync.afterWrite(identity, failed);
    }
  };

  return (
    <>
      <p className="upstream-note">{t('组织级管理 Key 仅显示默认工作区，工作区级管理 Key 仅显示所属工作区')}</p>
      {keys.some((item) => item.local) && (
        <p className="upstream-note">{t('停用或删除上游 Key 会同时停用本地令牌，恢复后需单独启用本地令牌')}</p>
      )}
      <div className="upstream-actions">
        <Input type="search" aria-label={t('搜索上游 Key')} placeholder={t('搜索名称或掩码')} value={query} disabled={saving}
          onChange={(event) => { setQuery(event.target.value); setPage(0); setEdit(null); }} />
        <Action disabled={saving || list.loading} onClick={refresh}>{t('刷新列表')}</Action>
      </div>
      {list.loading ? <p role="status">{t('正在读取上游 Key…')}</p> : list.error ? <p role="alert">{t(list.error.message)}</p> : (
        <>
          <div className="upstream-actions">
            <span className="upstream-note">{formatMessage('共 {0} 把 Key', { 0: filtered.length }, t)}</span>
            {pages > 1 && <div className="upstream-actions">
              <Action disabled={saving || !current} onClick={() => { setPage(current - 1); setEdit(null); }}>{t('上一页')}</Action>
              <span>{current + 1} / {pages}</span>
              <Action disabled={saving || current + 1 >= pages} onClick={() => { setPage(current + 1); setEdit(null); }}>{t('下一页')}</Action>
            </div>}
          </div>
          {(saving || notice) && <p role="status" className="upstream-feedback">{t(saving ? '正在提交上游 Key 操作…' : notice)}</p>}
          {error && <p role="alert" className="upstream-feedback">{t(error.message)}</p>}
          {!filtered.length && <p>{t(query.trim() ? '没有匹配的 Key' : '当前工作区没有可见的 Key')}</p>}
          {filtered.slice(current * pageSize, (current + 1) * pageSize).map((item) => (
            <KeyCard key={item.ref} item={item} editing={edit?.ref === item.ref ? edit : null} setEdit={setEdit}
              Input={Input} Action={Action} saving={saving} blocked={blocked} submit={submit} />
          ))}
        </>
      )}
    </>
  );
}

function KeyCard({ item, editing, setEdit, Input, Action, saving, blocked, submit }: Controls & {
  item: OpenRouterKey;
  editing: Edit | null;
  setEdit: (value: Edit | null) => void;
  saving: boolean;
  blocked: boolean;
  submit: (action: Exclude<OpenRouterKeyAction, { action: 'list' }>) => Promise<void>;
}) {
  const t = useOptionalI18n()?.t ?? tr;
  const { ref, disabled, expired, local, limit } = item;
  const value = editing?.value.trim() ?? '';
  const nextLimit = editing?.unlimited ? null : value ? Number(value) : NaN;
  const valid = nextLimit === null || nextLimit === 0 || (nextLimit >= 0.000001 && nextLimit < 1_000_000);
  return (
    <section aria-label={item.name} className="upstream-key">
      <div className="upstream-actions">
        <strong translate="no">{item.name}</strong>
        <span className={disabled || expired ? 'upstream-note' : ''}>
          {t(disabled ? '上游已停用' : '上游已启用')}
        </span>
        {expired && <span className="upstream-danger">{t('已过期')}</span>}
      </div>
      <div className="upstream-actions upstream-note">
        <code translate="no">{item.label}</code>
        <span>{t(item.currentManagement ? '当前管理 Key' : !local ? '未在本地使用' : local === 'enabled' ? '本地已启用' : '本地已停用')}</span>
      </div>
      <dl>
        <div><dt>{t('消费限额')}</dt><dd>{limit === null ? t('不限额') : formatUsd(limit, { exact: true })}</dd></div>
        <div><dt>{t('已用')}</dt><dd>{formatUsd(item.usage, { exact: true })}</dd></div>
        <div><dt>{t('剩余')}</dt><dd>{item.remaining === null && limit === null ? t('不限额') : t(formatUsd(item.remaining, { exact: true }))}</dd></div>
      </dl>
      <div className="upstream-actions upstream-note">
        <span>{t(resetLabels[item.reset ?? ''] ?? '不重置')}</span>
        <span>{item.expiresAt ? formatMessage('{0} 到期', { 0: formatDateTimeLocal(item.expiresAt) }, t) : t('永不过期')}</span>
      </div>
      {!item.currentManagement && !editing && <div className="upstream-actions">
        {!local && !expired && !disabled && <Action disabled={blocked} active onClick={() => setEdit({ ref, mode: 'use', value: '' })}>{t('在本地使用')}</Action>}
        <Action disabled={blocked} onClick={() => setEdit({ ref, mode: 'limit', value: limit?.toString() ?? '', unlimited: limit === null })}>{t('修改限额')}</Action>
        <Action disabled={blocked} onClick={() => void submit({ ref, action: 'update', changes: { disabled: !disabled } })}>
          {t(disabled ? '启用上游' : '停用上游')}
        </Action>
        <Action disabled={blocked} danger onClick={() => setEdit({ ref, mode: 'delete', value: '' })}>{t('删除上游 Key')}</Action>
      </div>}
      {editing && <div className="upstream-edit">
        {editing.mode === 'delete' ? (
          <p translate="no" className="upstream-danger">{formatMessage('删除上游 Key「{0}」后不可恢复，使用该 Key 的其他程序也会失效。', { 0: item.name }, t)}</p>
        ) : editing.mode === 'use' ? <label>
          {t('完整模型 Key')}
          <Input autoFocus type="password" value={editing.value} autoComplete="off" disabled={saving}
            onChange={(event) => setEdit({ ...editing, value: event.target.value })} />
        </label> : <>
          <label>{t('消费限额（USD）')}
            <Input autoFocus type="number" min="0" step="any" value={editing.value} disabled={saving}
              placeholder={t(editing.unlimited ? '不限额' : '留空不修改')}
              onChange={(event) => setEdit({ ...editing, value: event.target.value, unlimited: false })} />
          </label>
          {value && !valid && <p role="alert">{t('限额须为 0 或至少 0.000001 且小于 1000000 美元，也可选择不限额')}</p>}
        </>}
        <div className="upstream-actions">
          {editing.mode === 'limit' && <Action disabled={saving} active={editing.unlimited}
            onClick={() => setEdit({ ...editing, unlimited: true, value: '' })}>{t('不限额')}</Action>}
          <Action disabled={saving} onClick={() => setEdit(null)}>{t('取消')}</Action>
          {editing.mode === 'delete' ? <Action active danger disabled={blocked} onClick={() => void submit({ ref, action: 'delete', confirm: true })}>
            {t('确认删除上游 Key')}
          </Action> : editing.mode === 'use' ? <Action active disabled={blocked || !value} onClick={() => void submit({ ref, action: 'use', token: value })}>
            {t('保存到本地')}
          </Action> : <Action active disabled={blocked || !valid || nextLimit === limit}
            onClick={() => void submit({ ref, action: 'update', changes: { limit: nextLimit } })}>{t('保存限额')}</Action>}
        </div>
      </div>}
    </section>
  );
}
