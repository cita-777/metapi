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
import { NAVIGATION } from './navigation';
import { useI18n } from '../../../../i18n';
import { THEME_PALETTES, type ThemePaletteId } from '@/state/theme';

interface Command {
  id: string;
  label: string;
  group: string;
  run: () => void;
}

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
  const { t } = useI18n();
  const navigate = useNavigate();
  const [query, setQuery] = useState('');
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

  const commands = useMemo(() => {
    const q = query.toLowerCase().trim();
    return [
      ...NAVIGATION.filter((x) =>
        `${t(x.title)} ${x.path}`.toLowerCase().includes(q),
      ).map((x) => ({
        id: x.path,
        label: t(x.title),
        group: t('页面'),
        run: () => navigate(x.path),
      })),
      ...[
        {
          id: 'theme',
          label: dark ? '切换至浅色外观' : '切换至深色外观',
          group: '操作',
          run: onToggleDark,
        },
        {
          id: 'refresh',
          label: t('刷新数据'),
          group: t('操作'),
          run: onRefresh,
        },
        ...THEME_PALETTES.map((p) => ({
          id: `palette:${p.id}`,
          label: p.name,
          group: '主题',
          run: () => onPaletteChange(p.id),
        })),
      ].filter((c) => c.label.toLowerCase().includes(q)),
    ];
  }, [query, navigate, dark, onToggleDark, onRefresh, onPaletteChange, t]);

  return (
    <Dialog
      open={open}
      onOpenChange={(value) => {
        onOpenChange(value);
        if (!value) setQuery('');
      }}
    >
      <DialogContent closeLabel="关闭快速跳转" className="w-[38rem]">
        <DialogTitle>快速跳转与操作</DialogTitle>
        <DialogDescription>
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
          <ComboboxInputGroup className="mt-4">
            <ComboboxInput
              aria-label="搜索页面与操作"
              autoFocus
              placeholder="搜索…"
            />
          </ComboboxInputGroup>
          <ComboboxEmpty>没有找到匹配结果</ComboboxEmpty>
          <ComboboxList className="mt-2 max-h-[55dvh]">
            {(item: Command) => (
              <ComboboxItem key={item.id} value={item}>
                <span className="truncate">{item.label}</span>
                <span className="ml-auto text-xs opacity-60">{item.group}</span>
              </ComboboxItem>
            )}
          </ComboboxList>
        </ComboboxRoot>
      </DialogContent>
    </Dialog>
  );
}
