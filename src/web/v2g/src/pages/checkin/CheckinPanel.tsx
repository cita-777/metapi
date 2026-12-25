import { useMemo, useState } from 'react';
import { useErrorText } from '@/components/shared/ErrorText';
import { LampBoard, LampPanel, LampStatus } from '@/components/shared/Lamps';
import { Money } from '@/components/shared/Money';
import { formatTimeLocal } from '../../../../domain/displayFormat';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import type { ManagementAccount } from '../management/resourceQueries';
import { todayLamps, type CheckinLamp } from './checkinPresentation';

/** 不到这个数量时，列表本身就能看完，不需要总览。 */
const MIN_CONNECTIONS = 4;

/** 今日签到：一根灯柱是一个开启自动签到的连接，高度是奖励，颜色是结果。点一根只看这个连接的记录。 */
export function CheckinPanel({
  accounts,
  records,
  selected,
  onSelect,
}: {
  accounts: readonly ManagementAccount[];
  records: readonly CheckinItem[];
  selected: string | null;
  onSelect: (accountId: string | null) => void;
}) {
  const errorText = useErrorText();
  const lamps = useMemo(
    () =>
      todayLamps(accounts, records).map((lamp) =>
        lamp.state !== 'on' && lamp.record
          ? { ...lamp, status: errorText(lamp.status) }
          : lamp,
      ),
    [accounts, records, errorText],
  );
  const [active, setActive] = useState<CheckinLamp | null>(null);
  if (lamps.length < MIN_CONNECTIONS) return null;
  const shown = active ?? lamps.find((lamp) => lamp.id === selected);
  const count = (state: string) => lamps.filter((lamp) => lamp.record && lamp.state === state).length;
  const failed = count('error');
  const skipped = count('off');
  const reward = lamps.reduce((sum, lamp) => sum + lamp.reward, 0);
  return (
    <LampPanel
      label="今日签到"
      className="@2xl/panel:h-44"
      title={
        <span translate={shown ? 'no' : undefined} className="truncate">
          {shown ? shown.name : '今日签到'}
        </span>
      }
      value={
        !shown ? (
          <>
            {count('on')}
            <span className="cb-faint font-normal"> / {lamps.length}</span>
          </>
        ) : shown.reward > 0 ? (
          <>+<Money value={shown.reward} /></>
        ) : (
          <span className="text-2xl">{shown.state === 'on' ? '已签到' : shown.state === 'error' ? '失败' : shown.record ? '已跳过' : '未签到'}</span>
        )
      }
      note={
        shown ? (
          <LampStatus state={shown.state}>
            {shown.record?.createdAt && <span className="mr-3 tabular-nums">{formatTimeLocal(shown.record.createdAt)}</span>}
            {shown.state !== 'on' && shown.record && (
              <span translate="no" title={shown.status}>{shown.status}</span>
            )}
          </LampStatus>
        ) : (
          <span className="flex gap-3.5 tabular-nums">
            {reward > 0 && <span>得到 <Money value={reward} /></span>}
            {failed > 0 && <span className="text-[var(--cb-down)]">{`${failed} 个失败`}</span>}
            {skipped > 0 && <span>{`${skipped} 个跳过`}</span>}
          </span>
        )
      }
    >
      <LampBoard
        label="每个连接今天的签到结果"
        items={lamps}
        selected={selected}
        onActive={setActive}
        onOpen={(lamp) => onSelect(lamp.id === selected ? null : lamp.id)}
        className="h-24 @2xl/panel:h-full"
      />
    </LampPanel>
  );
}
