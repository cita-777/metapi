import { protocolLabels } from '../../../../domain/proxyProtocolPresentation';
import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronRight, Play, Plus, Power, PowerOff } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { SearchField, Switch } from '@/components/ui/controls';
import { Badge } from '@/components/ui/badge';
import { BrandAvatar } from '@/components/shared/BrandAvatar';
import { CopyButton } from '@/components/shared/CopyButton';
import { Money } from '@/components/shared/Money';
import { RowFailure } from '@/components/shared/RowFailure';
import { RowMenu } from '@/components/shared/RowMenu';
import { FactList, SpecFigures } from '@/components/shared/Specs';
import { flipPicked } from '@/components/shared/useSwitches';
import { Editor, Field, FormSection } from '@/components/shared/ManagementUi';
import { formatPrice } from '@/lib/modelPresentation';
import { isConversationModel } from '../../../../../shared/conversationModel';
import { formatCompactNumber, formatDurationMs } from '../../../../domain/displayFormat';
import { accessLamp, compareAccess, endpointLabel } from './modelAccess';
import type { ModelConnection, ModelsResources, ModelView } from './useModelsResources';
import { editConnectionPath } from '../management/siteSetup';

const SEARCHABLE_FROM = 8;

type GroupPrice = ModelView['detail']['pricingSources'][number]['groupPricing'][string];

function cachePrice(price: GroupPrice): string {
  return [
    price.cacheReadPerMillion != null && `缓存读 ${formatPrice(price.cacheReadPerMillion)}`,
    price.cacheCreationPerMillion != null && `写 ${formatPrice(price.cacheCreationPerMillion)}`,
  ]
    .filter(Boolean)
    .join('  ');
}

/** 能用的排在前面。顺序在打开时排好，拨开关时不跳动，之后新出现的接在最后。 */
function useOpeningOrder(connections: readonly ModelConnection[]): ModelConnection[] {
  const [order] = useState(
    () => new Map([...connections].sort(compareAccess).map(({ id }, index) => [id, index])),
  );
  const place = ({ id }: ModelConnection) => order.get(id) ?? order.size;
  return [...connections].sort((left, right) => place(left) - place(right));
}

const PROTOCOLS = ['chat', 'responses', 'messages', 'gemini'] as const;

/** 一个模型的详情：由哪些连接提供、走哪条路由、各处的价格。 */
export function ModelInspector({
  model,
  resources,
  onClose,
}: {
  model: ModelView;
  resources: ModelsResources;
  onClose: () => void;
}) {
  const { protocolCounts, contextLength } = model.detail;
  const { routesByModelId, modelAccess, power } = resources;
  const [query, setQuery] = useState('');
  const access = modelAccess.get(model.id);
  const connections = useOpeningOrder(access?.connections ?? []);
  const accounts = useMemo(
    () => new Map(power.rows.map((account) => [String(account.id), account])),
    [power.rows],
  );
  const needle = query.trim().toLowerCase();
  const shown = connections.filter((conn) =>
    `${conn.name} ${conn.site}`.toLowerCase().includes(needle),
  );
  const routes = routesByModelId.get(model.id) ?? [];
  // 凭据失效的连接要先更新凭据，直接启用不起作用。
  const stopped = connections.filter((conn) => conn.status === 'disabled');
  const running = connections.filter((conn) => conn.status === 'active');
  const flipAll = (picked: readonly ModelConnection[], on: boolean) =>
    void flipPicked(
      power,
      picked.flatMap(({ id }) => accounts.get(id) ?? []),
      on,
      (count) => `${count} 个连接`,
    );
  // 匹配规则也能带上这个模型，但想单独调整时仍然需要一条自己的路由。
  const hasOwnRoute = routes.some(
    (route) => route.modelPattern === model.id || route.displayName === model.id,
  );
  const createRoutePath = `/routes?create=1&model=${encodeURIComponent(model.id)}`;
  const unavailable = connections.length > 0 && !access?.activeCount;
  // 打开时就不能用才在顶部说明，恢复后原处改成可以调用。自己停用最后一个时不插进来，下面的开关不会移位。
  const [explained] = useState(unavailable);
  const prices = model.detail.pricingSources.flatMap((source) =>
    Object.entries(source.groupPricing).map(([group, price]) => ({ source, group, price })),
  );

  return (
    <Editor
      title={model.detail.name}
      avatar={<BrandAvatar model={model.id} size={36} />}
      onClose={onClose}
      footer={
        <>
          <CopyButton size="default" variant="secondary" value={model.id}>
            复制模型名
          </CopyButton>
          {isConversationModel(model.id) &&
            connections.length > 0 &&
            (unavailable ? (
              <span title="没有可用的连接">
                <Button disabled>
                  <Play />
                  试用
                </Button>
              </span>
            ) : (
              <Button asChild>
                <Link to={`/playground?model=${encodeURIComponent(model.id)}`}>
                  <Play />
                  试用
                </Link>
              </Button>
            ))}
        </>
      }
    >
      {explained && (
        <div
          role="status"
          data-ready={!unavailable}
          className="flex min-h-13 items-center justify-between gap-3 rounded-control bg-[var(--cb-warn-soft)] px-4 py-2.5 text-control font-medium text-[var(--cb-warn)] transition-colors duration-300 data-[ready=true]:bg-[var(--cb-up-soft)] data-[ready=true]:text-[var(--cb-up)]"
        >
          {unavailable ? '连接都不可用，暂时不能调用' : '可以调用了'}
          {unavailable && stopped.length > 0 && (
            <Button size="xs" className="shrink-0" onClick={() => flipAll(stopped, true)}>
              全部启用
            </Button>
          )}
        </div>
      )}

      <SpecFigures
        items={[
          {
            label: '上下文',
            value: contextLength ? formatCompactNumber(contextLength) : '',
            title: contextLength ? contextLength.toLocaleString() : '',
          },
          { label: '输入 / 百万', value: model.input === null ? '' : formatPrice(model.input) },
          { label: '输出 / 百万', value: model.output === null ? '' : formatPrice(model.output) },
        ]}
      />
      <FactList
        items={[
          {
            label: '接口',
            value: model.detail.supportedEndpointTypes.length > 0 && (
              <span translate="no">{model.detail.supportedEndpointTypes.map(endpointLabel).join('、')}</span>
            ),
          },
          {
            label: '平均延迟',
            value: model.detail.avgLatency !== null && formatDurationMs(model.detail.avgLatency),
          },
          {
            label: '站点',
            value: access && access.sites.size > 1 && access.sites.size < connections.length && `${access.sites.size} 个`,
          },
        ]}
      />
      {protocolCounts && (
        <FormSection
          title="同协议通道"
          plain="还没有"
          summary={PROTOCOLS.filter((protocol) => protocolCounts[protocol].supported > 0)
            .map((protocol) => <span key={protocol} translate="no">{protocolLabels[protocol]}</span>)}
        >
          <table className="w-full table-fixed text-right text-sm tabular-nums [&_th]:font-medium [&_th]:py-1">
            <thead className="cb-muted text-xs">
              <tr>
                <th scope="col" className="w-1/3 text-left">协议</th>
                <th scope="col">支持</th>
                <th scope="col">未知</th>
                <th scope="col">不支持</th>
              </tr>
            </thead>
            <tbody>
              {PROTOCOLS.map((protocol) => {
                const counts = protocolCounts[protocol];
                return (
                  <tr key={protocol} className="break-words">
                    <th scope="row" className="text-left" translate="no">{protocolLabels[protocol]}</th>
                    <td>{counts.supported}</td>
                    <td>{counts.unknown}</td>
                    <td>{counts.unsupported}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </FormSection>
      )}
      {model.detail.description && (
        <p translate="no" className="cb-muted text-sm leading-relaxed">
          {model.detail.description}
        </p>
      )}
      {model.detail.tags.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {model.detail.tags.map((tag) => (
            <Badge key={tag} variant="secondary">
              {tag}
            </Badge>
          ))}
        </div>
      )}

      <Field
        group
        label="连接"
        action={
          connections.length > 1 && (
            <RowMenu
              name="连接"
              items={[
                {
                  label: '全部启用',
                  icon: <Power />,
                  disabled: stopped.length === 0,
                  onSelect: () => flipAll(stopped, true),
                },
                {
                  label: '全部停用',
                  icon: <PowerOff />,
                  disabled: running.length === 0,
                  confirm: {
                    title: `停用这 ${running.length} 个连接？`,
                    description: '这些连接的其他模型也会停用，之后可以重新启用。',
                    confirmLabel: '全部停用',
                  },
                  onSelect: () => flipAll(running, false),
                },
              ]}
            />
          )
        }
      >
        {connections.length >= SEARCHABLE_FROM && (
          <SearchField
            value={query}
            onValueChange={setQuery}
            aria-label="搜索连接"
            placeholder={`搜索 ${connections.length} 个连接`}
          />
        )}
        {shown.length > 0 ? (
          <ul className="-mx-3 min-w-0">
            {shown.map((conn) => {
              const { state, status } = accessLamp(conn);
              const account = accounts.get(conn.id);
              const failure = account && power.failure(account);
              return (
                <li key={conn.id} className="cb-line flex min-h-12 items-center gap-3 px-3 py-2">
                  <span title={status} data-state={state} className="cb-lamp h-5 w-1.5 shrink-0 rounded-full" />
                  <div className="min-w-0 flex-1">
                    <p translate="no" className="truncate text-sm leading-snug font-semibold">{conn.name}</p>
                    {failure ? (
                      <RowFailure failure={failure} className="leading-relaxed" />
                    ) : (
                      <p className="cb-faint flex gap-2 text-xs leading-relaxed whitespace-nowrap">
                        {conn.site !== conn.name && <span translate="no" className="truncate">{conn.site}</span>}
                        <span className="shrink-0">{conn.type}</span>
                        {conn.tokens.length > 1 && (
                          <span
                            className="shrink-0"
                            title={conn.tokens
                              .map((token) => (token.available ? token.name : `${token.name}（不可用）`))
                              .join('、')}
                          >
                            {`${conn.tokens.length} 个令牌`}
                          </span>
                        )}
                        {state === 'warn' && <span className="shrink-0 font-medium text-[var(--cb-warn)]">{status}</span>}
                      </p>
                    )}
                  </div>
                  <span className="cb-faint flex shrink-0 gap-3 text-xs tabular-nums max-sm:flex-col max-sm:items-end max-sm:gap-0">
                    {conn.latency !== null && <span title="延迟">{formatDurationMs(conn.latency)}</span>}
                    {conn.balance != null && (
                      <span title="余额">
                        <Money value={conn.balance} compact />
                      </span>
                    )}
                  </span>
                  {conn.status === 'expired' ? (
                    <Button asChild size="xs" variant="secondary" className="shrink-0">
                      <Link to={editConnectionPath(conn.id)}>更新凭据</Link>
                    </Button>
                  ) : (
                    account && (
                      <Switch
                        size="sm"
                        aria-label={`启用连接 ${conn.name}`}
                        title="停用后，这个连接的其他模型也会停用"
                        {...power.propsOf(account)}
                      />
                    )
                  )}
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="cb-faint text-xs">{connections.length === 0 ? '还没有连接提供这个模型' : '没有匹配的连接'}</p>
        )}
      </Field>

      <Field
        group
        label="路由"
        action={
          routes.length > 0 &&
          !hasOwnRoute && (
            <Button asChild size="xs" variant="secondary">
              <Link to={createRoutePath}>
                <Plus />
                新建路由
              </Link>
            </Button>
          )
        }
      >
        {routes.length > 0 ? (
          <ul className="-mx-3 min-w-0">
            {routes.map((route) => (
              <li key={route.id} className="cb-line flex min-h-12 items-center gap-3 px-3 py-2">
                <Link
                  data-line-main
                  translate="no"
                  to={`/routes?edit=${encodeURIComponent(route.id)}`}
                  className="min-w-0 flex-1 truncate text-sm font-semibold"
                >
                  {route.displayName || route.modelPattern}
                </Link>
                {route.displayName && route.routeMode === 'pattern' && route.displayName !== route.modelPattern && (
                  <span translate="no" className="cb-faint max-w-[40%] shrink-0 truncate text-xs">
                    {route.modelPattern}
                  </span>
                )}
                <span className="cb-faint shrink-0 text-xs tabular-nums">
                  {route.enabled ? `${route.enabledChannelCount} 条通道` : '已停用'}
                </span>
                <ChevronRight className="cb-faint size-4 shrink-0" aria-hidden="true" />
              </li>
            ))}
          </ul>
        ) : (
          <Button asChild variant="secondary" className="justify-self-start">
            <Link to={createRoutePath}>
              <Plus />
              新建路由
            </Link>
          </Button>
        )}
      </Field>

      {prices.length > 0 && (
        <FormSection title="各连接的价格">
          <ul className="space-y-3 text-control">
            {prices.map(({ source, group, price }) => (
              <li key={`${source.accountId}:${group}`} className="flex items-baseline justify-between gap-4">
                <span translate="no" className="min-w-0 truncate">
                  {source.siteName}
                  {source.username && source.username !== source.siteName && (
                    <span className="cb-muted ml-2">{source.username}</span>
                  )}
                  <span className="cb-faint ml-2">{group}</span>
                </span>
                <span className="shrink-0 text-right font-semibold tabular-nums">
                  {price.quotaType === 0
                    ? `${formatPrice(price.inputPerMillion)} / ${formatPrice(price.outputPerMillion)}`
                    : price.perCallInput != null && price.perCallOutput != null
                      ? `${formatPrice(price.perCallInput)} / ${formatPrice(price.perCallOutput)} 每次`
                      : `${formatPrice(price.perCallTotal)} 每次`}
                  {price.quotaType === 0 && cachePrice(price) && (
                    <span className="cb-faint block text-xs font-normal">{cachePrice(price)}</span>
                  )}
                </span>
              </li>
            ))}
          </ul>
        </FormSection>
      )}
    </Editor>
  );
}
