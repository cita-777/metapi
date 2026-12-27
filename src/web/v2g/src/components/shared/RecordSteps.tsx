import { useLayoutEffect, useRef, useState, type MouseEvent as ReactMouseEvent } from 'react';
import { ChevronDown, ChevronUp } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useI18n } from '../../../../i18n';
import { releaseBack } from './leaving';
import { besideOpen, recordRow } from './records';

/** 刚按过哪个按钮。换了一条以后面板是新的，焦点接着放在同一个按钮上，可以连着按。 */
let pressed: { step: 'previous' | 'next'; at: number } | undefined;

const STEPS = [
  { step: 'previous', label: '上一条', Icon: ChevronUp },
  { step: 'next', label: '下一条', Icon: ChevronDown },
] as const;

/** 详情右上角的“上一条”“下一条”，按列表里的次序走。只有一条时不显示。 */
export function RecordSteps({ leave }: { leave: (go: () => void) => void }) {
  const { t } = useI18n();
  const [beside, setBeside] = useState({ previous: false, next: false });
  const group = useRef<HTMLSpanElement>(null);
  useLayoutEffect(() => {
    const { previous, next } = besideOpen();
    if (beside.previous !== Boolean(previous) || beside.next !== Boolean(next))
      setBeside({ previous: Boolean(previous), next: Boolean(next) });
    if (!pressed || !group.current) return;
    if (Date.now() - pressed.at < 1000) {
      const button = group.current.querySelector<HTMLElement>(`[data-step=${pressed.step}]:not(:disabled)`);
      (button ?? group.current.closest<HTMLElement>('[role=dialog]'))?.focus({ preventScroll: true });
    }
    pressed = undefined;
  });
  if (!beside.previous && !beside.next) return null;
  return (
    <span ref={group} className="inline-flex items-center">
      {STEPS.map(({ step, label, Icon }) => (
        <Button
          key={step}
          type="button"
          data-step={step}
          variant="ghost"
          size="icon-sm"
          aria-label={t(label)}
          title={t(label)}
          disabled={!beside[step]}
          onClick={() => {
            // 保存关掉面板后，列表上已经没有 aria-current，先记下用户点的目标。
            const record = besideOpen()[step];
            if (!record) return;
            leave(() => {
              if (!record.isConnected) return;
              pressed = { step, at: Date.now() };
              releaseBack();
              recordRow(record).scrollIntoView({ block: 'nearest' });
              record.click();
            });
          }}
        >
          <Icon />
        </Button>
      ))}
    </span>
  );
}

/** 点得动的东西。点在空白处不算要离开。 */
const PRESSABLE =
  'a[href], button, input, textarea, select, label, summary, [role=button], [role=switch], [role=checkbox], [role=tab], [role=combobox]';

/**
 * 有没保存的内容时，页面上盖着一层透明的挡板。点到能点的东西，先问要不要放弃，确认以后把那一下补上。
 * 返回确认以后要做的事；点在空白处返回 null。
 */
export function pressUnder(event: ReactMouseEvent, close: () => void): (() => void) | null {
  const shield = event.currentTarget;
  const under = document.elementsFromPoint(event.clientX, event.clientY).find((element) => element !== shield);
  const target = under?.closest<HTMLElement>(PRESSABLE);
  if (!target || target.matches(':disabled') || target.closest('[data-record]')?.hasAttribute('aria-current')) return null;
  return () => {
    releaseBack();
    // 换成另一条记录、去别的页面时，抽屉跟着换掉；别的操作先把抽屉关上。
    if (!target.closest('a[href], [data-record]')) close();
    target.focus({ preventScroll: true });
    target.click();
  };
}
