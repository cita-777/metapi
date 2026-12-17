import React, { useState } from 'react';
import CenteredModal from '../../components/CenteredModal.js';
import ResponsiveFormGrid from '../../components/ResponsiveFormGrid.js';
import ModernSelect from '../../components/ModernSelect.js';
import { api } from '../../api.js';
import { useToast } from '../../components/Toast.js';
import { tr } from '../../i18n.js';

const inputStyle: React.CSSProperties = {
  width: '100%',
  padding: '10px 14px',
  border: '1px solid var(--color-border)',
  borderRadius: 'var(--radius-sm)',
  fontSize: 13,
  outline: 'none',
  background: 'var(--color-bg-inset)',
  color: 'var(--color-text-primary)',
};

function parseAccountExtraConfig(account: any): Record<string, any> {
  try {
    return JSON.parse(account?.extraConfig || '{}') || {};
  } catch {
    return {};
  }
}

function extractManagedSub2ApiAuth(account: any) {
  const parsed = parseAccountExtraConfig(account);
  const auth = parsed?.sub2apiAuth || {};
  return {
    refreshToken:
      typeof auth.refreshToken === 'string' ? auth.refreshToken : '',
    tokenExpiresAt: auth.tokenExpiresAt ? String(auth.tokenExpiresAt) : '',
  };
}

function extractPlatformUserId(account: any): string {
  const parsed = parseAccountExtraConfig(account);
  const raw = parsed?.platformUserId;
  const value = Number.parseInt(String(raw ?? ''), 10);
  if (Number.isFinite(value) && value > 0) return String(value);
  // Fallback: guess from a numeric suffix in the username.
  const guessed = Number.parseInt(
    String(account?.username || '').match(/(\d{3,8})$/)?.[1] || '',
    10,
  );
  return Number.isFinite(guessed) && guessed > 0 ? String(guessed) : '';
}

function readSiteCheckinPaths(account: any): { statusPath: string; claimPath: string } | null {
  const raw = account?.site?.checkinConfig;
  if (!raw) return null;
  let parsed: any = raw;
  if (typeof raw === 'string') {
    try { parsed = JSON.parse(raw); } catch { return null; }
  }
  if (!parsed || parsed.mode !== 'custom') return null;
  return {
    statusPath: parsed.statusRequest?.path || '',
    claimPath: parsed.claimRequest?.path || '',
  };
}

type EditAccountModalProps = {
  open: boolean;
  account: any | null;
  onClose: () => void;
  onSaved: () => void;
};

export default function EditAccountModal({
  open,
  account,
  onClose,
  onSaved,
}: EditAccountModalProps) {
  const toast = useToast();
  const [editForm, setEditForm] = useState({
    username: '',
    status: 'active' as 'active' | 'disabled' | 'expired',
    checkinEnabled: true,
    checkinStatusPath: '',
    checkinClaimPath: '',
    unitCost: '',
    accessToken: '',
    apiToken: '',
    isPinned: false,
    refreshToken: '',
    tokenExpiresAt: '',
    platformUserId: '',
  });
  const [savingEdit, setSavingEdit] = useState(false);

  // Sync form when account changes
  const lastAccountIdRef = React.useRef<number | null>(null);
  if (account && account.id !== lastAccountIdRef.current) {
    lastAccountIdRef.current = account.id;
    const managedAuth = extractManagedSub2ApiAuth(account);
    const siteCheckin = readSiteCheckinPaths(account);
    // Sub2API has no native check-in: without a saved site config the switch
    // stays off instead of offering a check-in that can never run.
    const isSub2ApiAccount = (account?.site?.platform || '').toLowerCase() === 'sub2api';
    const nextForm = {
      username: account?.username || '',
      status: (account?.status === 'disabled' || account?.status === 'expired'
        ? account.status
        : 'active') as 'active' | 'disabled' | 'expired',
      checkinEnabled: isSub2ApiAccount
        ? Boolean(siteCheckin) && account?.checkinEnabled !== false
        : account?.checkinEnabled !== false,
      checkinStatusPath: siteCheckin?.statusPath || '',
      checkinClaimPath: siteCheckin?.claimPath || '',
      unitCost:
        account?.unitCost === null || account?.unitCost === undefined
          ? ''
          : String(account.unitCost),
      accessToken: '',
      apiToken: '',
      isPinned: !!account?.isPinned,
      refreshToken: managedAuth.refreshToken,
      tokenExpiresAt: managedAuth.tokenExpiresAt,
      platformUserId: extractPlatformUserId(account),
    };
    if (JSON.stringify(nextForm) !== JSON.stringify(editForm)) {
      setEditForm(nextForm);
    }
  }
  if (!account && lastAccountIdRef.current !== null) {
    lastAccountIdRef.current = null;
  }

  const handleClose = () => {
    setSavingEdit(false);
    onClose();
  };

  const handleSave = async () => {
    if (!account) return;
    const siteSupportsCheckin = (account?.site?.platform || '').toLowerCase() === 'sub2api';
    if (siteSupportsCheckin && editForm.checkinEnabled) {
      const statusPath = editForm.checkinStatusPath.trim();
      const claimPath = editForm.checkinClaimPath.trim();
      if (!statusPath.startsWith('/') || !claimPath.startsWith('/')) {
        toast.error(tr('请填写以 / 开头的签到状态接口与领取接口，或取消勾选启用签到'));
        setSavingEdit(false);
        return;
      }
    }
    setSavingEdit(true);
    try {
      const nextAccessToken = editForm.accessToken.trim();
      const isApiKeyAccount =
        (account?.credentialMode || '').toLowerCase() === 'apikey';
      // 填了新 Session Token（非 apikey 账号）→ 走 rebind-session（服务端验证
      // + 置 active + 刷新余额/模型/路由），否则只做元数据更新（PUT）。
      if (nextAccessToken && !isApiKeyAccount) {
        await api.rebindAccountSession(account.id, {
          accessToken: nextAccessToken,
          platformUserId: editForm.platformUserId.trim()
            ? Number.parseInt(editForm.platformUserId.trim(), 10)
            : undefined,
          refreshToken: editForm.refreshToken.trim() || undefined,
          tokenExpiresAt: editForm.tokenExpiresAt.trim()
            ? Number.parseInt(editForm.tokenExpiresAt.trim(), 10)
            : undefined,
        });
        toast.success(tr('账号已重新绑定'));
      } else {
        const isSub2ApiAccount =
          (account?.site?.platform || '').toLowerCase() === 'sub2api';
        await api.updateAccount(account.id, {
          username: editForm.username.trim() || undefined,
          status: editForm.status,
          checkinEnabled: editForm.checkinEnabled,
          unitCost: editForm.unitCost.trim()
            ? Number(editForm.unitCost.trim())
            : null,
          accessToken: undefined,
          apiToken: editForm.apiToken.trim() || undefined,
          isPinned: editForm.isPinned,
          // These keys are only meaningful for sub2api sites; sending them as
          // null on other platforms previously tripped the server's
          // "managed auth patch" path and forced a slow model refresh.
          ...(isSub2ApiAccount
            ? {
                refreshToken: editForm.refreshToken.trim() || null,
                tokenExpiresAt: editForm.tokenExpiresAt.trim()
                  ? Number.parseInt(editForm.tokenExpiresAt.trim(), 10)
                  : null,
              }
            : {}),
          platformUserId: editForm.platformUserId.trim()
            ? Number.parseInt(editForm.platformUserId.trim(), 10)
            : null,
        });
        const supportsSiteCheckin =
          (account?.site?.platform || '').toLowerCase() === 'sub2api';
        if (supportsSiteCheckin) {
          const previous = readSiteCheckinPaths(account);
          const nextStatusPath = editForm.checkinStatusPath.trim();
          const nextClaimPath = editForm.checkinClaimPath.trim();
          const pathsChanged =
            editForm.checkinEnabled &&
            nextStatusPath.startsWith('/') &&
            nextClaimPath.startsWith('/') &&
            (!previous ||
              previous.statusPath !== nextStatusPath ||
              previous.claimPath !== nextClaimPath);
          if (pathsChanged) {
            try {
              const detection = await api.detectSiteCheckin(account.siteId, {
                accountId: account.id,
                statusPath: nextStatusPath,
                claimPath: nextClaimPath,
              });
              await api.updateSite(account.siteId, { checkinConfig: detection.config });
              toast.success(`签到接口已保存（识别为 ${detection.presetName}）`);
            } catch {
              toast.error(tr('签到接口未能识别，账号其他信息已保存'));
            }
          }
        }
        toast.success(tr('账号已更新'));
      }
      handleClose();
      onSaved();
    } catch (e) {
      const eMessage = e instanceof Error ? e.message : String(e);
      toast.error(eMessage || tr('更新账号失败'));
    } finally {
      setSavingEdit(false);
    }
  };

  return (
    <CenteredModal
      open={open}
      onClose={handleClose}
      title={tr('编辑账号')}
      maxWidth={860}
      bodyStyle={{ display: 'flex', flexDirection: 'column', gap: 12 }}
      footer={
        <>
          <button onClick={handleClose} className="btn btn-ghost">
            {tr('取消')}
          </button>
          <button
            onClick={handleSave}
            disabled={savingEdit}
            className="btn btn-primary"
          >
            {savingEdit ? (
              <>
                <span
                  className="spinner spinner-sm"
                  style={{
                    borderTopColor: 'white',
                    borderColor: 'rgba(255,255,255,0.3)',
                  }}
                />{' '}
                {tr('保存中...')}
              </>
            ) : (
              tr('保存修改')
            )}
          </button>
        </>
      }
    >
      {account ? (
        <ResponsiveFormGrid>
          <input
            placeholder={tr('账号名称')}
            value={editForm.username}
            onChange={(e) =>
              setEditForm((prev) => ({
                ...prev,
                username: e.target.value,
              }))
            }
            style={inputStyle}
          />
          <ModernSelect
            value={editForm.status}
            onChange={(value) =>
              setEditForm((prev) => ({
                ...prev,
                status: (value === 'disabled' || value === 'expired'
                  ? value
                  : 'active') as 'active' | 'disabled' | 'expired',
              }))
            }
            options={[
              { value: 'active', label: 'active' },
              { value: 'disabled', label: 'disabled' },
              { value: 'expired', label: 'expired' },
            ]}
            placeholder={tr('状态')}
          />
          <input
            placeholder={tr('单位成本（可选）')}
            value={editForm.unitCost}
            onChange={(e) =>
              setEditForm((prev) => ({
                ...prev,
                unitCost: e.target.value,
              }))
            }
            style={inputStyle}
          />
          <label
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: 8,
              ...inputStyle,
            }}
          >
            <input
              type="checkbox"
              checked={editForm.checkinEnabled}
              onChange={(e) =>
                setEditForm((prev) => ({
                  ...prev,
                  checkinEnabled: e.target.checked,
                }))
              }
            />
            {(account?.site?.platform || '').toLowerCase() === 'sub2api'
              ? tr('启用签到（该站点所有连接共用接口）')
              : tr('启用签到')}
          </label>
          {(account?.site?.platform || '').toLowerCase() === 'sub2api' &&
            editForm.checkinEnabled && (
              <>
                <input
                  placeholder={tr('签到状态接口，如 /api/checkin/status')}
                  value={editForm.checkinStatusPath}
                  onChange={(e) =>
                    setEditForm((prev) => ({
                      ...prev,
                      checkinStatusPath: e.target.value.trim(),
                    }))
                  }
                  style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                />
                <input
                  placeholder={tr('签到领取接口，如 /api/checkin')}
                  value={editForm.checkinClaimPath}
                  onChange={(e) =>
                    setEditForm((prev) => ({
                      ...prev,
                      checkinClaimPath: e.target.value.trim(),
                    }))
                  }
                  style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
                />
                <div style={{ fontSize: 12, color: 'var(--color-text-muted)' }}>
                  {tr('保存时会用这个连接读取一次状态接口，自动识别协议；不定时，跟随全局签到任务。')}
                </div>
              </>
            )}
          <input
            placeholder={tr('Access Token（留空保持不变）')}
            value={editForm.accessToken}
            onChange={(e) =>
              setEditForm((prev) => ({
                ...prev,
                accessToken: e.target.value,
              }))
            }
            style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
          />
          {(account?.site?.platform || '').toLowerCase() === 'new-api' && (
            <input
              placeholder={tr('用户 ID')}
              value={editForm.platformUserId}
              onChange={(e) =>
                setEditForm((prev) => ({
                  ...prev,
                  platformUserId: e.target.value.replace(/\D/g, ''),
                }))
              }
              style={inputStyle}
            />
          )}
          <input
            placeholder={tr('API Token（可选，留空保持不变）')}
            value={editForm.apiToken}
            onChange={(e) =>
              setEditForm((prev) => ({
                ...prev,
                apiToken: e.target.value,
              }))
            }
            style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
          />
          {(account?.site?.platform || '').toLowerCase() === 'sub2api' && (
            <>
              <input
                placeholder="refresh_token"
                value={editForm.refreshToken}
                onChange={(e) =>
                  setEditForm((prev) => ({
                    ...prev,
                    refreshToken: e.target.value,
                  }))
                }
                style={{ ...inputStyle, fontFamily: 'var(--font-mono)' }}
              />
              <input
                placeholder="token_expires_at"
                value={editForm.tokenExpiresAt}
                onChange={(e) =>
                  setEditForm((prev) => ({
                    ...prev,
                    tokenExpiresAt: e.target.value.replace(/\D/g, ''),
                  }))
                }
                style={inputStyle}
              />
            </>
          )}
        </ResponsiveFormGrid>
      ) : null}
    </CenteredModal>
  );
}
