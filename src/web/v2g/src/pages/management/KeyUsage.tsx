import { useCredentialSession } from "./keyActions";
import { Link } from "react-router-dom";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/overlays";
import { Leave, useShell } from "@/components/shared/Drawers";
import { CopyButton } from "@/components/shared/CopyButton";
import { RowFailure } from "@/components/shared/RowFailure";
import { useDomainResource } from "@/app/domainResources";
import { SITE_DOCS_URL } from "../../../../docsLink";
import { formatMessage, useI18n } from "../../../../i18n";
import { maskedKey } from "./KeyCard";
import { readKeyValue, type ManagementDownstreamKey } from "./resourceQueries";

export type KeyUsageTarget = {
  name: string;
  title: string;
  /** 刚新建、替换或读到的，手里就有完整的密钥。 */
  apiKey?: string;
  /** 从列表打开的先显示带星号的，读到完整的再换上。 */
  saved?: ManagementDownstreamKey;
};

function CopyRow({ label, value, canCopy = true }: { label: string; value: string; canCopy?: boolean }) {
  const { t } = useI18n();
  return (
    <div className="grid gap-2">
      <p className="text-control font-semibold">{label}</p>
      <div className="flex items-start gap-2 rounded-control bg-[var(--cb-well)] py-1.5 pr-1.5 pl-4">
        <code className="min-w-0 flex-1 self-center py-1.5 font-mono text-control leading-relaxed break-all">
          {value}
        </code>
        <CopyButton aria-label={formatMessage("复制 {label}", { label: t(label) }, t)} disabled={!canCopy} value={value} />
      </div>
    </div>
  );
}

/** 应用里要填的地址和密钥。管理端与代理接口同源，直接用当前访问地址。 */
export function KeyUsage({
  name,
  title,
  apiKey,
  saved,
  onClose,
}: KeyUsageTarget & { onClose: () => void }) {
  const { language } = useI18n();
  const current = useCredentialSession(onClose);
  const id = saved?.id ?? 0;
  const full = useDomainResource([], (signal) => readKeyValue(id, { signal }), { enabled: current && !apiKey, resourceKey: id });
  const key = current ? apiKey ?? full.data : undefined;
  const { origin } = window.location;
  const { present, remove } = useShell("dialog");
  return (
    <Dialog open={present} onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="max-h-[calc(100dvh-2rem)] overflow-y-auto sm:max-w-xl">
        <Leave then={remove} />
        <DialogHeader>
          <DialogTitle>
            {title}
            <span translate="no" className="ml-2 font-normal wrap-anywhere text-muted-foreground">
              {name}
            </span>
          </DialogTitle>
        </DialogHeader>
        <DialogBody className="my-0 max-h-none space-y-5 overflow-visible">
          <CopyRow
            label="API Key"
            value={key ?? (saved ? maskedKey(saved) : "")}
            canCopy={Boolean(key)}
          />
          {current && full.error && (
            <RowFailure
              className="-mt-3"
              failure={{ what: "没有读到完整的密钥", error: full.error, retry: () => void full.reload() }}
            />
          )}
          <CopyRow label="API 地址" value={`${origin}/v1`} />
          <CopyRow label="API 地址（Claude Code）" value={origin} />
        </DialogBody>
        <DialogFooter className="flex-wrap">
          <Button variant="ghost" asChild>
            <a
              href={`${SITE_DOCS_URL}${language === "zh" ? "/zh" : ""}/client-integration`}
              target="_blank"
              rel="noreferrer"
            >
              配置教程
            </a>
          </Button>
          <Button variant="secondary" asChild>
            <Link to="/playground">去操练场试用</Link>
          </Button>
          <Button onClick={onClose}>完成</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
