import { useMemo, useState } from 'react';
import { useErrorText } from '@/components/shared/ErrorText';
import { LampMatrix, LampPanel, LampStatus } from '@/components/shared/Lamps';
import { Money } from '@/components/shared/Money';
import { useI18n } from '@/i18n';
import { siteBeside } from '../../../../domain/connectionLabel';
import { formatDayLabel, formatTimeLocal, formatUsd } from '../../../../domain/displayFormat';
import type { CheckinItem } from '../../../../domain/operationsContracts';
import { rewardSum, type Punch } from './checkinPresentation';
import { PunchCard } from './PunchCard';
import type { CheckinCard } from './useCheckinCard';

/** 再多就不分天了，只看今天的，一个连接一盏小灯。 */
const MAX_COLUMNS = 150;

/** 正号也占一格。按每个字符约 0.55em 估算宽度，缩到正文字号仍放不下时再换行。 */
function RewardReading({ value }: { value: number }) {
  const widthInEm = (formatUsd(value).length + 1) * 0.55;
  return (
    <span translate="no" className="@container block wrap-anywhere whitespace-normal">
      <span style={{ fontSize: `clamp(1rem, 100cqi / ${widthInEm}, 1em)` }}>
        +<Money value={value} className="whitespace-normal" />
      </span>
    </span>
  );
}

/** 签到总览：左边是今天签了几个，右边是每个连接最近一个月的打卡表。指到哪一格，读数就换成那一天。 */
export function CheckinPanel({
  card: { days, records, rows: cards, todayUnavailable },
  checking,
  selected,
  onSelect,
  onOpen,
}: {
  card: CheckinCard;
  /** 正在签到的连接。 */
  checking: readonly number[];
  /** 正在只看哪个连接的记录。 */
  selected: string | null;
  onSelect: (accountId: string | null) => void;
  onOpen: (record: CheckinItem) => void;
}) {
  const { language } = useI18n();
  const errorText = useErrorText();
  // 开始签到时最后一条是哪条，之后多出来的才是这次的结果。
  const [since, setSince] = useState<number | null>(null);
  if (records && checking.length > 0 !== (since !== null)) setSince(checking.length > 0 ? (records[0]?.id ?? 0) : null);
  const rows = useMemo(
    () =>
      cards.map((cells) =>
        cells.map((cell, index) => ({
          ...cell,
          status: cell.state !== 'on' && cell.record ? errorText(cell.status) : cell.status,
          waiting:
            index === cells.length - 1 && since !== null && cell.latest <= since && checking.includes(cell.account.id),
        })),
      ),
    [cards, checking, since, errorText],
  );
  const [activeId, setActive] = useState<string | null>(null);
  if (rows.length === 0) return null;
  const today = rows.map((cells) => cells.at(-1)!);
  const active = activeId === null ? null : (rows.flat().find((cell) => cell.id === activeId) ?? null);
  const shown = active ?? today.find((cell) => String(cell.account.id) === selected);
  const unavailable = todayUnavailable && (!shown || shown.day === days.at(-1));
  const count = (state: string) => today.filter((cell) => cell.record && cell.state === state).length;
  const failed = count('error');
  const skipped = count('off');
  const reward = rewardSum(today);
  const total = rewardSum(rows.flat());
  const open = (cell: Punch) => cell.record && onOpen(cell.record);
  const point = (cell: Punch | null) => setActive(cell?.id ?? null);
  const site = shown && siteBeside(shown.name, shown.account.site.name);
  const summary = todayUnavailable ? '无法读取签到状态' : (
    <span className="flex flex-wrap gap-x-3.5 gap-y-1 tabular-nums wrap-anywhere whitespace-normal">
      {failed > 0 && <span className="text-[var(--cb-down)]">{`${failed} 个失败`}</span>}
      {skipped > 0 && <span>{`${skipped} 个跳过`}</span>}
      {reward > 0 && <span>得到 <Money value={reward} className="inline-block max-w-full whitespace-normal" /></span>}
      {total > reward && <span>{`近 ${days.length} 天`} <Money value={total} className="inline-block max-w-full whitespace-normal" /></span>}
    </span>
  );
  return (
    <LampPanel
      label="签到总览"
      className="@2xl/panel:min-h-46"
      title={
        shown ? (
          <span translate="no" className="truncate">
            {shown.name}
            {site && <span className="cb-faint ml-2 font-normal">{site}</span>}
          </span>
        ) : (
          '今日签到'
        )
      }
      value={
        !records ? (
          <span className="cb-faint font-normal">– / {today.length}</span>
        ) : unavailable ? (
          <span className="text-2xl">状态未知</span>
        ) : !shown ? (
          <>
            {count('on')}
            <span className="cb-faint font-normal"> / {today.length}</span>
          </>
        ) : shown.reward > 0 ? (
          <RewardReading value={shown.reward} />
        ) : (
          <span className="text-2xl">{!shown.record ? '没有签到' : shown.state === 'on' ? '已签到' : shown.state === 'error' ? '失败' : '已跳过'}</span>
        )
      }
      note={
        !records ? null : !shown ? summary : (
          <span className="grid wrap-anywhere whitespace-normal">
            {/* 汇总金额换行时保留它占的高度，免得查看某天时打卡表从指针下移走。 */}
            <span aria-hidden="true" className="invisible [grid-area:1/1]">{summary}</span>
            <span className="[grid-area:1/1]">
              <LampStatus state={shown.state}>
                <span className="tabular-nums first-letter:uppercase">
                  {formatDayLabel(new Date(shown.day).toISOString(), language)}
                  {shown.record?.createdAt && ` ${formatTimeLocal(shown.record.createdAt)}`}
                </span>
                {shown.state !== 'on' && shown.record && (
                  <span translate="no" className="ml-3">{shown.status}</span>
                )}
              </LampStatus>
            </span>
          </span>
        )
      }
    >
      {rows.length > MAX_COLUMNS ? (
        <LampMatrix items={today} label="每个连接今天的签到结果" onActive={point} onOpen={open} />
      ) : (
        <PunchCard
          key={records ? 'punched' : 'blank'}
          rows={rows}
          days={days}
          selected={selected}
          active={active}
          onActive={point}
          onOpen={open}
          onSelect={onSelect}
        />
      )}
    </LampPanel>
  );
}
