import { Link } from "react-router-dom";
import { Copy } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/overlays";
import { copyText } from "@/components/shared/ManagementUi";
import { SITE_DOCS_URL } from "../../../../docsLink";
import { formatMessage, useI18n } from "../../../../i18n";

export type KeyUsageTarget = {
  name: string;
  apiKey: string;
  title: string;
};

function CopyRow({ label, value }: { label: string; value: string }) {
  const { t } = useI18n();
  return (
    <div className="grid gap-2">
      <p className="text-control font-semibold">{label}</p>
      <div className="flex items-start gap-2 rounded-control bg-[var(--cb-well)] py-1.5 pr-1.5 pl-4">
        <code className="min-w-0 flex-1 self-center py-1.5 font-mono text-control leading-relaxed break-all">
          {value}
        </code>
        <Button
          size="icon-xs"
          variant="ghost"
          aria-label={formatMessage("复制 {label}", { label: t(label) }, t)}
          onClick={() => void copyText(value)}
        >
          <Copy />
        </Button>
      </div>
    </div>
  );
}

/** 应用里要填的地址和密钥。管理端与代理接口同源，直接用当前访问地址。 */
export function KeyUsage({
  name,
  apiKey,
  title,
  onClose,
}: KeyUsageTarget & { onClose: () => void }) {
  const { language } = useI18n();
  const { origin } = window.location;
  return (
    <Dialog open onOpenChange={(open) => { if (!open) onClose(); }}>
      <DialogContent className="sm:max-w-xl">
        <DialogHeader>
          <DialogTitle>
            {title}
            <span translate="no" className="ml-2 font-normal text-muted-foreground">
              {name}
            </span>
          </DialogTitle>
        </DialogHeader>
        <DialogBody className="my-0 space-y-5">
          <CopyRow label="API Key" value={apiKey} />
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
