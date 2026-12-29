import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from '@/components/ui/overlays';
import {
  ComboboxEmpty,
  ComboboxInput,
  ComboboxInputGroup,
  ComboboxItem,
  ComboboxList,
  ComboboxRoot,
} from '@/components/ui/combobox';
import { useRecordSearch } from './useRecordSearch';
import { NAVIGATION } from './navigation';
import { formatRecordMessage } from '../../../../domain/errorMessage';
import { formatMessage, useI18n } from '../../../../i18n';
import { THEME_PALETTES, type ThemePaletteId } from '@/state/theme';

interface Command {
  id: string;
  label: string;
  /** 右侧的类别，页面和操作不写。 */
  kind?: string;
  /** 类别前面的补充，例如所属站点。 */
  note?: string;
  /** 用户自己起的名字，不翻译。 */
  record?: boolean;
  run: () => void;
}

/** 直接打开对应页面的新建窗口，不用先找到页面再找按钮。 */
const CREATE_ACTIONS = [
  { path: '/sites?create=1', label: '添加站点' },
  { path: '/sites?connect=any', label: '添加连接' },
  { path: '/oauth?create=1', label: '添加订阅账号' },
  { path: '/downstream-keys?create=1', label: '创建下游密钥' },
  { path: '/routes?create=1', label: '新建路由' },
];

export function GlobalCommandPalette({
  open,
  onOpenChange,
  dark,
  onToggleDark,
  onPaletteChange,
  onRefresh,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  dark: boolean;
  onToggleDark: () => void;
  palette: ThemePaletteId;
  onPaletteChange: (value: ThemePaletteId) => void;
  onRefresh: () => void;
}) {
  const { language, t } = useI18n();
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
  const records = useRecordSearch(open ? query : '');
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.isComposing || e.keyCode === 229) return;
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        if (
          !open &&
          document.querySelector('[data-workbench-modal]:not([hidden])')
        )
          return;
        e.preventDefault();
        onOpenChange(!open);
      }
    };
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [open, onOpenChange]);

  const commands = useMemo((): Command[] => {
    const q = query.toLowerCase().trim();
    return [
      ...NAVIGATION.filter((x) =>
        `${t(x.title)} ${x.path}`.toLowerCase().includes(q),
      ).map((x) => ({
        id: x.path,
        label: t(x.title),
        run: () => navigate(x.path),
      })),
      ...[
        ...CREATE_ACTIONS.map((action) => ({
          id: action.path,
          label: t(action.label),
          run: () => navigate(action.path),
        })),
        {
          id: 'theme',
          label: t(dark ? '切换至浅色外观' : '切换至深色外观'),
          run: onToggleDark,
        },
        {
          id: 'refresh',
          label: t('刷新数据'),
          run: onRefresh,
        },
        ...THEME_PALETTES.map((p) => ({
          id: `palette:${p.id}`,
          label: formatMessage('配色：{name}', { name: t(p.name) }, t),
          run: () => onPaletteChange(p.id),
        })),
      ].filter((c) => c.label.toLowerCase().includes(q)),
      ...records.items.map(({ path, failed, ...item }) => ({
        ...item,
        label: failed === undefined ? item.label : formatRecordMessage(item.label, { language, translate: t, failed }),
        id: `record:${path}`,
        record: true,
        run: () => navigate(path),
      })),
    ];
  }, [query, records.items, navigate, dark, onToggleDark, onRefresh, onPaletteChange, language, t]);

  return (
    <Dialog
      open={open}
      onOpenChange={(value) => {
        onOpenChange(value);
        if (!value) setQuery('');
      }}
    >
      <DialogContent closeLabel="关闭快速跳转" className="w-[38rem] gap-2 p-3">
        <DialogTitle className="sr-only">快速跳转与操作</DialogTitle>
        <DialogDescription className="sr-only">
          搜索页面与操作，方向键选择，Enter 打开。
        </DialogDescription>
        <ComboboxRoot
          inline
          open
          autoHighlight
          items={commands}
          filter={null}
          inputValue={query}
          onInputValueChange={setQuery}
          onValueChange={(item: Command | null) => {
            if (item) {
              onOpenChange(false);
              setQuery('');
              item.run();
            }
          }}
          itemToStringLabel={(item: Command) => item.label}
        >
          {/* 右侧让出关闭按钮。 */}
          <ComboboxInputGroup className="w-auto mr-10">
            <ComboboxInput
              aria-label="搜索页面与操作"
              autoFocus
              placeholder="搜索页面、站点、模型…"
            />
          </ComboboxInputGroup>
          <ComboboxEmpty>{records.searching ? '正在搜索…' : records.error ?? '没有找到匹配结果'}</ComboboxEmpty>
          <ComboboxList className="mt-2 max-h-[55dvh]">
            {(item: Command) => (
              <ComboboxItem key={item.id} value={item}>
                <span translate={item.record ? 'no' : undefined} title={item.label} className="min-w-0 truncate">
                  {item.label}
                </span>
                {item.kind && (
                  <span className="cb-faint ml-auto flex max-w-[45%] shrink-0 gap-2 pl-3 text-xs">
                    {item.note && <span translate="no" className="truncate">{item.note}</span>}
                    <span className="shrink-0">{t(item.kind)}</span>
                  </span>
                )}
              </ComboboxItem>
            )}
          </ComboboxList>
        </ComboboxRoot>
      </DialogContent>
    </Dialog>
  );
}
