import { useCallback, useState } from 'react';
import { formatErrorDisplay } from '../../../../domain/errorMessage';
import { translateText, useOptionalI18n } from '../../i18n';

const FALLBACK_I18N = {
  language: 'zh' as const,
  t: (text: string) => translateText(text, 'zh'),
};

/**
 * 统一展示报错文案：中文界面下把已知英文换为中文，不认识的英文提示“无法识别”并可展开原文；
 * 英文界面下原文为英文时直接显示原文，中文则走 i18n 词条翻译。
 */
export function ErrorText({
  error,
  status,
  expandable = false,
}: {
  error: unknown;
  status?: number | null;
  /** 空间足够的提示块和详情区设为 true，不认识的英文可点“查看原文”展开。 */
  expandable?: boolean;
}) {
  const { language, t } = useOptionalI18n() ?? FALLBACK_I18N;
  const localized = formatErrorDisplay(error, { language, translate: t, status });
  const [expandedDetail, setExpandedDetail] = useState<string | null>(null);
  if (!localized.text) return null;
  const open = expandable && localized.detail !== null && expandedDetail === localized.detail;
  return (
    <>
      <span translate="no">{localized.text}</span>
      {expandable && localized.detail && (
        <span className="mt-1.5 block">
          <button
            type="button"
            aria-expanded={open}
            onClick={(event) => {
              event.stopPropagation();
              setExpandedDetail(open ? null : localized.detail);
            }}
            className="cursor-pointer text-xs font-medium underline underline-offset-4 opacity-80 outline-none hover:opacity-100 focus-visible:ring-2 focus-visible:ring-ring"
          >
            {open ? '收起原文' : '查看原文'}
          </button>
          {open && (
            <span
              translate="no"
              className="mt-1.5 block rounded-lg bg-black/5 px-2.5 py-2 font-mono text-xs leading-relaxed break-all whitespace-pre-wrap dark:bg-white/5"
            >
              {localized.detail}
            </span>
          )}
        </span>
      )}
    </>
  );
}

/** 用于 title、aria-label、灯状态等只能传纯文本的位置。 */
export function useErrorText() {
  const { language, t } = useOptionalI18n() ?? FALLBACK_I18N;
  return useCallback(
    (error: unknown, status?: number | null) =>
      formatErrorDisplay(error, { language, translate: t, status }).text,
    [language, t],
  );
}
