import { useCallback, useMemo, useState } from 'react';
import { LampMatrix, LampMeter, LampPanel, LampStatus, type LampItem } from '@/components/shared/Lamps';
import { RouteAvatar } from './RouteAvatar';
import type { RouteItem } from './routePresentation';

/** 不到这个数量时，列表本身就能看完，不需要总览。 */
const MIN_ROUTES = 12;
/** 可用通道到这个数量就算充足，灯最亮。 */
const AMPLE_CHANNELS = 4;

export interface RouteSummary {
  route: RouteItem;
  name: string;
  eligibleCount: number;
  availability: 'ready' | 'blocked' | 'disabled';
}

interface RouteLamp extends LampItem {
  row: RouteSummary;
}

const LAMP = { ready: 'on', blocked: 'error', disabled: 'off' } as const;

/** 路由总览：一盏灯是一条路由，越亮可用通道越多，红灯没有可用通道。 */
export function RoutePanel({ rows, onOpen }: { rows: readonly RouteSummary[]; onOpen: (id: string) => void }) {
  const [active, setActive] = useState<RouteLamp | null>(null);
  const lamps = useMemo<RouteLamp[]>(
    () =>
      rows.map((row) => ({
        id: row.route.id,
        name: row.name,
        state: LAMP[row.availability],
        status:
          row.availability === 'disabled'
            ? '已停用'
            : row.eligibleCount > 0
              ? `${row.eligibleCount} 条通道可用`
              : '没有可用通道',
        level: (row.eligibleCount - 1) / (AMPLE_CHANNELS - 1),
        row,
      })),
    [rows],
  );
  const open = useCallback((lamp: RouteLamp) => onOpen(lamp.id), [onOpen]);
  if (rows.length < MIN_ROUTES) return null;
  const ready = rows.filter((row) => row.availability === 'ready').length;
  const blocked = rows.filter((row) => row.availability === 'blocked').length;
  return (
    <LampPanel
      label="路由总览"
      title={
        active ? (
          <>
            <RouteAvatar route={active.row.route} size={16} onInk />
            <span translate="no" className="truncate">{active.name}</span>
          </>
        ) : (
          '可用路由'
        )
      }
      value={
        <>
          {active ? active.row.eligibleCount : ready}
          <span className="cb-faint font-normal">
            {' '}/ {active ? active.row.route.channels.length : rows.length}
          </span>
        </>
      }
      note={
        active ? (
          <LampStatus state={active.state}>{active.status}</LampStatus>
        ) : (
          blocked > 0 && `${blocked} 条没有可用通道`
        )
      }
    >
      <LampMatrix
        label="每条路由的可用通道"
        items={lamps}
        onActive={setActive}
        onOpen={open}
        className="@max-2xl/panel:hidden"
      />
      {/* 面板窄时灯阵会变得很高，只显示比例。 */}
      <LampMeter label="可用路由的比例" value={ready / rows.length} alert={false} className="@2xl/panel:hidden" />
    </LampPanel>
  );
}
