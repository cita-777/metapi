import { useMemo, useState } from "react";
import { ArrowRight } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { useDomainResource } from "@/app/domainResources";
import { LampBoard } from "@/components/shared/Lamps";
import { GuardedLink, useEditorLeave } from "@/components/shared/ManagementUi";
import { RowFailure } from "@/components/shared/RowFailure";
import { SpecFigures } from "@/components/shared/Specs";
import { useI18n } from "@/i18n";
import { formatCompactNumber, formatInteger, formatUsd } from "../../../../domain/displayFormat";
import { logsPath } from "../proxy-logs/useLogFilters";
import { trendSlots, trendTotals, type TrendRange, type TrendSlot } from "./keyTrend";
import { api } from "./resourceQueries";

const RANGES: { value: TrendRange; label: string }[] = [
  { value: "24h", label: "24 小时" },
  { value: "7d", label: "7 天" },
  { value: "all", label: "全部" },
];

/** 没有调用的时候，灯都在，只是没有亮。 */
const DARK: TrendSlot[] = Array.from({ length: 24 }, (_, index) => ({
  id: String(index),
  name: "",
  state: "off",
  status: "没有调用",
  level: 0,
  start: 0,
  end: 0,
  requests: 0,
  success: 0,
  failed: 0,
  tokens: 0,
  cost: 0, unknownCost: 0, unknownTokens: 0,
}));

/** 一把密钥用了多少。灯柱是每个时段的请求数，颜色是有没有失败；指到哪一根，所有读数都换成那一段。 */
export function KeyStats({ id }: { id: number }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const leave = useEditorLeave();
  const [range, setRange] = useState<TrendRange>("24h");
  const [active, setActive] = useState<TrendSlot | null>(null);
  const resource = useDomainResource(
    ["usage", "downstreamKeys"],
    (signal) =>
      api.downstreamKeys.trend(
        { id, range, timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone },
        { signal },
      ),
    { resourceKey: `${id}:${range}` },
  );
  // 换时间范围时先留着原来的，读到了再换，面板不会塌一下。
  const [kept, setKept] = useState({ range, buckets: resource.data?.buckets });
  if (resource.data && resource.data.buckets !== kept.buckets) setKept({ range, buckets: resource.data.buckets });
  const { buckets } = kept;
  const slots = useMemo(() => trendSlots(buckets ?? [], kept.range), [buckets, kept.range]);
  const totals = useMemo(() => trendTotals(buckets ?? []), [buckets]);
  const shown = active ?? totals;
  const unknownLabel = t("未知");
  const unknownNote = (count: number) => count ? t(`另有 ${count} 次请求未知`) : undefined;
  return (
    <section aria-label="用量" className="grid gap-6">
      <div className="cb-ocean cb-ink p-5" data-guessing={(resource.loading && !resource.data) || undefined}>
        <div className="flex items-start justify-between gap-3">
          <p className="cb-muted min-w-0 truncate text-control font-semibold tabular-nums">
            {active ? <span translate="no">{active.name}</span> : "请求"}
          </p>
          <GuardedLink
            to={logsPath({ keyId: id })}
            className="cb-muted -my-1 -mr-2 flex h-7 shrink-0 items-center gap-1 rounded-full px-2 text-xs font-medium outline-none hover:bg-[var(--cb-well)] hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring"
          >
            使用日志
            <ArrowRight aria-hidden="true" className="size-3.5" />
          </GuardedLink>
        </div>
        <p className="cb-kept mt-3 flex items-baseline gap-3">
          <span className="text-[2.125rem] leading-none font-semibold tracking-[-0.035em]">
            {resource.data?.usageUnavailable ? unknownLabel : buckets ? formatInteger(shown.requests) : "–"}
          </span>
          {shown.failed > 0 && (
            <span className="cb-muted text-xs">
              <span
                aria-hidden="true"
                data-state={shown.failed * 2 >= shown.requests ? "error" : "warn"}
                className="cb-lamp mr-1.5 inline-block size-1.5 rounded-full align-middle"
              />
              {`${formatInteger(shown.failed)} 次失败`}
            </span>
          )}
        </p>
        <LampBoard
          key={`${kept.range}:${buckets === undefined}`}
          label="每个时段的请求数"
          items={slots.length > 0 ? slots : DARK}
          onActive={(slot) => setActive(slot && slot.end > 0 ? slot : null)}
          // 点一根，去看那一段的日志。触屏第一次点只换读数。
          onOpen={(slot) => {
            if (slot.end === 0) return;
            leave(() => void navigate(logsPath({ keyId: id, range: slot })));
          }}
          className="cb-kept mt-5 h-20"
        />
        <div role="group" aria-label="时间范围" className="-mx-2 mt-4 -mb-1 flex gap-1">
          {RANGES.map(({ value, label }) => (
            <button
              key={value}
              type="button"
              aria-pressed={value === range}
              onClick={() => {
                setActive(null);
                setRange(value);
              }}
              className="cb-faint h-7 cursor-pointer rounded-full px-2.5 text-xs font-medium outline-none transition-colors hover:text-[var(--cb-text)] focus-visible:ring-2 focus-visible:ring-ring aria-pressed:bg-[var(--cb-well)] aria-pressed:text-[var(--cb-text)]"
            >
              {label}
            </button>
          ))}
        </div>
      </div>
      {resource.error ? (
        <RowFailure failure={{ what: "没有读到用量", error: resource.error, retry: () => void resource.reload() }} />
      ) : (
        shown.requests > 0 && (
          <SpecFigures
            fit
            items={[
              { label: "成功率", value: `${Math.floor((shown.success / shown.requests) * 1000) / 10}%` },
              { label: "Token", value: shown.unknownTokens === shown.requests ? unknownLabel : formatCompactNumber(shown.tokens), note: unknownNote(shown.unknownTokens), title: shown.unknownTokens === shown.requests ? undefined : formatInteger(shown.tokens) },
              { label: "费用", value: shown.unknownCost === shown.requests ? unknownLabel : formatUsd(shown.cost), note: unknownNote(shown.unknownCost), title: shown.unknownCost === shown.requests ? undefined : formatUsd(shown.cost, { exact: true }) },
            ]}
          />
        )
      )}
    </section>
  );
}
