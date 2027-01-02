import { Fragment, type ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { useI18n } from '@/i18n';
import { Button } from '@/components/ui/button';
import { Choice, ConfirmButton } from '@/components/shared/ManagementUi';
import { Money } from '@/components/shared/Money';
import { TimeAgo } from '@/components/shared/TimeAgo';
import { formatDateTimeLocal, formatDurationMs, formatInteger } from '../../../../domain/displayFormat';
import {
  candidateOf,
  explainReason,
  isCooling,
  type RouteChannel,
  type RouteConnection,
  type RouteItem,
} from './routePresentation';

export interface TokenOption {
  id: number;
  name: string;
}

/** 点开一条通道后看到的内容：为什么选它、运行情况，以及少用的设置。 */
export function ChannelDetails({
  route,
  channel,
  connection,
  locked,
  tokens,
  onTokenChange,
  onExcludeModel,
}: {
  route: RouteItem;
  channel: RouteChannel;
  connection: RouteConnection | undefined;
  locked: boolean;
  /** 这个连接里能调用同一个模型的令牌。 */
  tokens: TokenOption[];
  onTokenChange: (tokenId: number) => void;
  /** 在这条通道的站点禁用它的模型；不知道具体模型时不传。 */
  onExcludeModel?: () => void;
}) {
  const { t } = useI18n();
  const reason = candidateOf(route, channel)?.reason;
  const record = connection?.record;
  const selectable = !locked && !channel.oauthRouteUnitId && tokens.length > 1;
  const facts: { label: string; value: ReactNode }[] = [
    {
      label: '令牌',
      value: selectable && (
        <Choice
          label="使用的令牌"
          placeholder="连接的默认令牌"
          value={channel.tokenId === null ? '' : String(channel.tokenId)}
          onChange={(id) => onTokenChange(Number(id))}
          options={tokens.map((token) => ({ value: String(token.id), label: token.name, translate: false }))}
          className="-mx-2.5 -my-1 w-fit data-[size=default]:h-7 max-w-[calc(100%+1.25rem)] gap-1.5 rounded-[8px] border-0 bg-transparent px-2.5 text-xs hover:bg-[var(--cb-well)] md:text-xs [@media(hover:none)]:bg-[var(--cb-well)]"
        />
      ),
    },
    {
      label: '请求',
      value: record && record.success + record.failed > 0 && (
        <>
          {`${formatInteger(record.success)} 次成功`}
          {record.failed > 0 && <span className="cb-faint">{`，${formatInteger(record.failed)} 次失败`}</span>}
        </>
      ),
    },
    { label: '平均延迟', value: connection && connection.latency > 0 && formatDurationMs(connection.latency) },
    { label: '花费', value: record && record.cost > 0 && <Money value={record.cost} /> },
    { label: '余额', value: connection?.balance != null && <Money value={connection.balance} /> },
    { label: '最近使用', value: record?.lastUsedAt && <TimeAgo value={record.lastUsedAt} /> },
    { label: '连续失败', value: record && record.consecutiveFails > 0 && `${record.consecutiveFails} 次` },
    { label: '冷却到', value: isCooling(record?.cooldownUntil) && formatDateTimeLocal(record.cooldownUntil) },
    {
      label: '路由池',
      value: record?.poolMembers?.map(({ accountId, name, cooldownUntil }, index) => (
        <Fragment key={accountId}>
          {index > 0 && '、'}
          <span translate="no">{name}</span>
          {isCooling(cooldownUntil) && <span className="cb-muted"> ({t('冷却到')} {formatDateTimeLocal(cooldownUntil)})</span>}
        </Fragment>
      )),
    },
    { label: '设置', value: record?.manual && '手动调整过，重新生成时保留' },
  ].filter((fact) => fact.value);
  // 站点名可能和界面词条同名，单独放进不翻译的元素。
  const [beforeSite, afterSite] = t('在 {0} 禁用这个模型？').split('{0}');
  return (
    <div className="relative z-[1] grid cursor-default gap-3.5 pt-1 pb-3.5 pl-4.5 text-xs select-text" data-no-drag>
      {facts.length > 0 && (
        <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-1.5 leading-5">
          {facts.map((fact) => (
            <Fragment key={fact.label}>
              <dt className="cb-faint">{fact.label}</dt>
              <dd className="min-w-0 break-words tabular-nums">{fact.value}</dd>
            </Fragment>
          ))}
        </dl>
      )}
      {/* 正常可用不用再说一遍。 */}
      {reason && reason !== '可用' && <p className="cb-muted leading-relaxed break-words">{explainReason(reason)}</p>}
      <div className="flex flex-wrap gap-2 empty:hidden">
        {locked && record && (
          // 在新标签页打开，这里没保存的修改不会丢。
          <Button asChild size="xs" variant="secondary">
            <Link to={`/routes?edit=${record.routeId}`} target="_blank">编辑来源路由</Link>
          </Button>
        )}
        {!locked && onExcludeModel && connection && (
          <ConfirmButton
            type="button"
            size="xs"
            variant="ghost"
            className="-ml-3"
            title={<>{beforeSite}<span translate="no">{connection.site}</span>{afterSite}</>}
            description="这个站点的所有连接都会立即停止自动匹配该模型。重新生成路由后，还需保存当前路由才能移除其中保留的相关手动通道。"
            confirmLabel="禁用模型"
            onConfirm={onExcludeModel}
          >
            在这个站点禁用此模型
          </ConfirmButton>
        )}
      </div>
    </div>
  );
}
