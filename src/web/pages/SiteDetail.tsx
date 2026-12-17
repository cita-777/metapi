import { lazy, Suspense, useEffect, useState } from 'react';
import { useLocation, useParams, useNavigate } from 'react-router-dom';
import { api } from '../api.js';
import { useToast } from '../components/Toast.js';
import { platformBadgeClass } from './sites/sitePresentation.js';
import { StatusPill } from '../components/StatusText.js';
import { tr } from '../i18n.js';
import SiteCheckinSettings from './sites/SiteCheckinSettings.js';

const Accounts = lazy(() => import('./Accounts.js'));

type SiteDetail = {
  id: number;
  name: string;
  url: string;
  platform?: string;
  status?: string;
  // Configuration is persisted JSON and parsed by the server before any
  // check-in request. Never evaluate user-provided code.
  checkinConfig?: unknown | null;
};

export default function SiteDetail() {
  const { id } = useParams<{ id: string }>();
  const navigate = useNavigate();
  const location = useLocation();
  // 从站点列表跳转时携带来源 search（?page=N 等），返回按钮恢复列表原页。
  const backSearch = (location.state as { fromSearch?: string } | null)?.fromSearch || '';
  const toast = useToast();

  const [site, setSite] = useState<SiteDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [activeTab, setActiveTab] = useState<'connections' | 'checkin'>('connections');

  useEffect(() => {
    if (!id) return;
    loadSite();
  }, [id]);

  const saveCheckinConfig = async (checkinConfig: unknown | null) => {
    if (!site) return;
    try {
      const updated = await api.updateSite(site.id, { checkinConfig });
      setSite(updated);
      toast.success(tr('签到设置已保存'));
    } catch (error) {
      toast.error(error instanceof Error ? error.message : tr('保存签到设置失败'));
      throw error;
    }
  };

  const loadSite = async () => {
    if (!id) return;
    setLoading(true);
    try {
      const data = await api.getSite(Number(id));
      setSite(data);
    } catch {
      toast.error(tr('加载站点失败'));
      navigate('/sites');
    } finally {
      setLoading(false);
    }
  };

  if (loading) {
    return (
      <div className="page-container">
        <div style={{ textAlign: 'center', padding: '40px' }}>{tr('加载中...')}</div>
      </div>
    );
  }

  if (!site) {
    return (
      <div className="page-container">
        <div style={{ textAlign: 'center', padding: '40px' }}>{tr('站点不存在')}</div>
      </div>
    );
  }

  return (
    <div className="page-container">
      <div className="page-header" style={{ marginBottom: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <button
            onClick={() => navigate(backSearch ? `/sites${backSearch}` : '/sites')}
            className="btn btn-ghost"
            style={{ padding: '6px 12px' }}
          >
            {tr('← 返回')}
          </button>
          <h2 className="page-title" style={{ margin: 0 }}>
            <span data-i18n-skip>{site.name}</span>
          </h2>
          {site.platform && (
            <span className={`badge ${platformBadgeClass(site.platform)}`} style={{ fontSize: 11 }}>
              {site.platform}
            </span>
          )}
          <StatusPill
            badgeClass={site.status === 'disabled' ? 'badge-muted' : 'badge-success'}
            style={{ fontSize: 11 }}
          >
            {site.status === 'disabled' ? tr('禁用') : tr('启用')}
          </StatusPill>
        </div>
        <div className="pill-tabs" role="tablist" aria-label={tr('站点详情')} style={{ marginTop: 18, width: '100%' }}>
          <button type="button" role="tab" aria-selected={activeTab === 'connections'} className={`pill-tab ${activeTab === 'connections' ? 'active' : ''}`} onClick={() => setActiveTab('connections')}>{tr('连接管理')}</button>
          <button type="button" role="tab" aria-selected={activeTab === 'checkin'} className={`pill-tab ${activeTab === 'checkin' ? 'active' : ''}`} onClick={() => setActiveTab('checkin')}>{tr('签到设置')}</button>
        </div>
      </div>

      {activeTab === 'connections' ? (
        <Suspense fallback={<div style={{ textAlign: 'center', padding: '40px' }}>{tr('加载中...')}</div>}>
          <Accounts siteId={site.id} />
        </Suspense>
      ) : <SiteCheckinSettings site={site} onSave={saveCheckinConfig} />}
    </div>
  );
}
