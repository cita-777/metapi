import { Link } from 'react-router-dom';
import { useDomainResource } from '@/app/domainResources';
import { EnumLabel } from '@/components/shared/EnumLabel';
import { ErrorText } from '@/components/shared/ErrorText';
import { LampStatus } from '@/components/shared/Lamps';
import { Editor, FormSection } from '@/components/shared/ManagementUi';
import { FactList, RawRecord } from '@/components/shared/Specs';
import { Button } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { api } from '../../../../api';
import { formatDateTimeLocal } from '../../../../domain/displayFormat';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import { editConnectionPath } from '../management/siteSetup';
import { CheckinHistory } from './CheckinHistory';
import { CheckinReward, checkinLamp, type Punch } from './checkinPresentation';

const RESULTS = { on: '已签到', warn: '已签到', error: '签到失败', off: '已跳过' } as const;

/** 一次签到的详情：结果和完整说明在前，签到方式在后。 */
export function CheckinDetail({
  item,
  name,
  connected,
  history,
  onOpen,
  busy,
  onRetry,
  onClose,
}: {
  item: CheckinItem;
  name: string;
  /** 连接还在，可以打开或重新签到。 */
  connected: boolean;
  /** 这个连接最近一个月的签到，不再自动签到的没有。 */
  history?: readonly Punch[];
  onOpen: (record: CheckinItem) => void;
  busy: boolean;
  onRetry: () => void;
  onClose: () => void;
}) {
  const presets = useDomainResource(['sites'], (signal) => api.getSiteCheckinPresets(signal), {
    enabled: item.presetId !== null,
  });
  const lamp = checkinLamp(item.status);
  const preset = item.presetId && (presets.data?.find((entry) => entry.id === item.presetId)?.label ?? item.presetId);
  return (
    <Editor
      title={name}
      translateTitle={false}
      description={item.createdAt ? formatDateTimeLocal(item.createdAt) : undefined}
      onClose={onClose}
      footer={
        connected && item.accountId != null && (
          <>
            <Button variant="secondary" asChild>
              <Link to={editConnectionPath(item.accountId)}>查看连接</Link>
            </Button>
            {item.canRetry && item.status !== 'success' && (
              <Button disabled={busy} onClick={onRetry}>
                重新签到
              </Button>
            )}
          </>
        )
      }
    >
      {lamp === 'on' ? (
        <div className="grid gap-2.5">
          {item.reward && (
            <p className="text-[2.125rem] leading-none font-semibold tracking-[-0.035em] tabular-nums"><CheckinReward item={item} /></p>
          )}
          <p className="cb-muted text-sm"><LampStatus state={lamp}>{item.message || '已签到'}</LampStatus></p>
        </div>
      ) : (
        <div
          className={cn(
            'grid gap-1.5 rounded-[18px] px-4 py-3.5 text-sm leading-relaxed',
            lamp === 'error' ? 'bg-[var(--cb-down-soft)]' : 'bg-[var(--cb-well)]',
          )}
        >
          <p className="flex items-center font-semibold"><LampStatus state={lamp}>{RESULTS[lamp]}</LampStatus></p>
          {item.message && (
            <p className="break-words whitespace-pre-wrap">
              <ErrorText error={item.message} expandable />
            </p>
          )}
        </div>
      )}
      {history && <CheckinHistory cells={history} current={item} onOpen={onOpen} />}
      <FactList
        items={[
          { label: '站点', value: item.siteName && item.siteName !== name && <span translate="no">{item.siteName}</span> },
          {
            label: '奖励核实',
            value: item.verificationState && item.verificationState !== 'not_applicable' && (
              <EnumLabel kind="verificationState" value={item.verificationState} />
            ),
          },
          { label: '签到方式', value: preset && <span translate="no">{preset}</span> },
        ]}
      />
      <FormSection title="原始记录">
        <RawRecord name="原始记录" value={item} />
      </FormSection>
    </Editor>
  );
}
