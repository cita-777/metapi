import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { useDomainResource } from "@/app/domainResources";
import { LampBoard, LampPanel, LampStatus } from "@/components/shared/Lamps";
import { Choice, Editor } from "@/components/shared/ManagementUi";
import { FactList, SpecTiles } from "@/components/shared/Specs";
import { TimeAgo } from "@/components/shared/TimeAgo";
import { Button } from "@/components/ui/button";
import {
  formatCompactNumber,
  formatDateTimeMinuteLocal,
  formatInteger,
  formatUsd,
} from "../../../../domain/displayFormat";
import { trendSlots, trendTotals, type TrendRange, type TrendSlot } from "./keyTrend";
import { ResourceFeedback } from "./ResourceFeedback";
import { api, type ManagementDownstreamKey } from "./resourceQueries";

const RANGES = [
  { value: "24h", label: "24 小时" },
  { value: "7d", label: "7 天" },
  { value: "all", label: "全部" },
];

/** 一把密钥的用量：灯柱是每个时段的请求数，颜色是有没有失败。 */
export function KeyStats({ value, onClose }: { value: ManagementDownstreamKey; onClose: () => void }) {
  const [range, setRange] = useState<TrendRange>("24h");
  const [active, setActive] = useState<TrendSlot | null>(null);
  const resource = useDomainResource(
    ["usage", "downstreamKeys"],
    (signal) =>
      api.getDownstreamApiKeyTrend(
        value.id,
        { range, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone },
        { signal },
      ),
    { resourceKey: `${value.id}:${range}` },
  );
  const buckets = resource.data?.buckets;
  const slots = useMemo(() => trendSlots(buckets ?? [], range), [buckets, range]);
  const totals = useMemo(() => trendTotals(buckets ?? []), [buckets]);
  const shown = active ?? totals;
  return (
    <Editor
      title={value.name}
      description={<span translate="no" className="font-mono">{value.keyMasked}</span>}
      onClose={onClose}
      footer={
        <Button variant="secondary" asChild>
          <Link to={`/logs?keyId=${value.id}`}>使用日志</Link>
        </Button>
      }
    >
      <Choice
        tiles
        label="时间范围"
        value={range}
        onChange={(next) => {
          setActive(null);
          setRange(next as TrendRange);
        }}
        options={RANGES}
        className="grid-cols-3"
      />
      <ResourceFeedback loading={resource.loading && !buckets} error={resource.error} retry={() => void resource.reload()} />
      {buckets && slots.length === 0 && <p className="cb-muted py-6 text-center text-sm">这段时间没有调用</p>}
      {buckets && slots.length > 0 && (
        <>
          <LampPanel
            label="请求趋势"
            title={active ? <span className="truncate tabular-nums">{active.name}</span> : "请求"}
            value={formatInteger(shown.requests)}
            note={
              active ? (
                <LampStatus state={active.state}>
                  {active.failed > 0 && <span className="mr-3">{`${active.failed} 次失败`}</span>}
                  {formatUsd(active.cost)}
                </LampStatus>
              ) : (
                totals.failed > 0 && `${formatInteger(totals.failed)} 次失败`
              )
            }
          >
            <LampBoard
              label="每个时段的请求数"
              items={slots}
              onActive={setActive}
              // 触屏没有悬停，点一下也显示这个时段。
              onOpen={setActive}
              className="h-24"
            />
          </LampPanel>
          <SpecTiles
            items={[
              { label: "成功率", value: `${((totals.success / Math.max(1, totals.requests)) * 100).toFixed(1)}%` },
              { label: "Token", value: formatCompactNumber(totals.tokens), title: formatInteger(totals.tokens) },
              { label: "费用", value: formatUsd(totals.cost), title: formatUsd(totals.cost, { exact: true }) },
            ]}
          />
        </>
      )}
      <FactList
        items={[
          { label: "最近使用", value: value.lastUsedAt && <TimeAgo value={value.lastUsedAt} /> },
          { label: "到期时间", value: value.expiresAt && formatDateTimeMinuteLocal(value.expiresAt) },
          { label: "分组", value: value.groupName && <span translate="no">{value.groupName}</span> },
          { label: "标签", value: value.tags.length > 0 && <span translate="no">{value.tags.join("，")}</span> },
          { label: "备注", value: value.description && <span translate="no">{value.description}</span> },
          { label: "创建时间", value: value.createdAt && formatDateTimeMinuteLocal(value.createdAt) },
        ]}
      />
    </Editor>
  );
}
