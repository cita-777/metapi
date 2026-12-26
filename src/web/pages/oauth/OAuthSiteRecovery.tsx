import { api } from '../../api.js';
import { useAsyncResource } from '../../components/useAsyncResource.js';
import { useRowLoading } from '../../components/useRowLoading.js';
import { useToast } from '../../components/Toast.js';
import { disabledOAuthSites, oauthSiteRestoreDescription } from '../../domain/siteConnection.js';
import { formatMessage, tr } from '../../i18n.js';

export default function OAuthSiteRecovery({ refreshConnections }: { refreshConnections: () => Promise<unknown> }) {
  const sites = useAsyncResource((signal) => api.getManagementSites({ signal }));
  const { rowLoading, withRowLoading } = useRowLoading();
  const toast = useToast();
  const disabled = disabledOAuthSites(sites.data);
  const restore = (site: typeof disabled[number]) => {
    const prompt = formatMessage('启用站点“{0}”？', { 0: site.name });
    if (!window.confirm(`${prompt}\n${tr(oauthSiteRestoreDescription(site))}`)) return;
    void withRowLoading(site.id, async () => {
      try {
        const result = await api.updateManagementSite(site.id, { status: 'active' }, {}, 'oauth');
        if (result?.success !== true || result.id !== site.id) throw new Error('启用站点失败');
      } catch (error) {
        toast.error(error instanceof Error ? error.message : '启用站点失败');
        return;
      }
      toast.success('站点已启用');
      await Promise.all([
        sites.reload({ silent: true }),
        refreshConnections().catch(() => toast.error('OAuth 连接列表刷新失败')),
      ]);
    });
  };

  if (sites.error) {
    return (
      <div role="alert" className="card oauth-page-message oauth-page-message-error">
        <div className="oauth-page-message-head">
          加载站点列表失败
          <button type="button" className="btn btn-ghost" onClick={() => void sites.reload()}>重试</button>
        </div>
      </div>
    );
  }
  if (!disabled.length) return null;

  return (
    <section className="card oauth-page-message oauth-page-message-info">
      <div className="card-title">已停用的授权站点</div>
      {disabled.map((site) => (
        <div key={site.id} className="oauth-page-message-meta">
          <span translate="no" style={{ flex: '1 1 140px', overflowWrap: 'anywhere' }}>{site.name}</span>
          <button
            type="button"
            className="btn btn-ghost oauth-outline-button"
            aria-label={formatMessage('启用站点 {0}', { 0: site.name })}
            disabled={rowLoading[site.id] || sites.refreshing}
            onClick={() => restore(site)}
          >
            启用站点
          </button>
        </div>
      ))}
    </section>
  );
}
