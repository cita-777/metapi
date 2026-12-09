import { Check, Monitor, Moon, Palette, RotateCcw, Sun } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from '@/components/ui/overlays';
import {
  SegmentedControl,
  SegmentedControlItem,
} from '@/components/ui/controls';
import {
  DEFAULT_PALETTE,
  THEME_PALETTES,
  getPaletteMeta,
  type ThemePaletteId,
} from '@/state/theme';
import { cn } from '@/lib/utils';

export function ThemePicker({
  palette,
  onPaletteChange,
  dark,
  onDarkChange,
  mode,
  onModeChange,
}: {
  palette: ThemePaletteId;
  onPaletteChange: (next: ThemePaletteId) => void;
  dark: boolean;
  onDarkChange: (next: boolean) => void;
  mode?: 'light' | 'dark' | 'system';
  onModeChange?: (mode: 'light' | 'dark' | 'system') => void;
}) {
  const currentPalette = getPaletteMeta(palette);
  const isCustom = palette !== DEFAULT_PALETTE;

  return (
    <Popover>
      <Tooltip>
        <TooltipTrigger asChild>
          <PopoverTrigger asChild>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              aria-label={`主题配色：${currentPalette.name}`}
              className="gap-1.5 px-2.5 text-xs text-[var(--cb-text)]"
            >
              <span
                aria-hidden="true"
                className="size-2.5 shrink-0 rounded-full bg-[var(--cb-primary)] ring-2 ring-[var(--cb-line-2)]"
              />
              <Palette className="size-3.5 text-[var(--cb-muted)] @lg/topbar:hidden" />
              <span className="hidden @lg/topbar:inline">{currentPalette.name}</span>
            </Button>
          </PopoverTrigger>
        </TooltipTrigger>
        <TooltipContent>切换外观与主题配色</TooltipContent>
      </Tooltip>

      <PopoverContent
        align="end"
        className="w-[min(19.5rem,calc(100vw-1.5rem))] space-y-3.5 p-3.5"
      >
        <div className="flex items-center justify-between gap-2">
          <div>
            <p className="text-sm font-semibold leading-5 text-[var(--cb-text)]">
              外观与主题配色
            </p>
            <p className="text-xs text-[var(--cb-muted)]">
              外观偏好保存在当前浏览器
            </p>
          </div>
          {isCustom && (
            <Button
              type="button"
              variant="ghost"
              size="xs"
              onClick={() => onPaletteChange(DEFAULT_PALETTE)}
              className="text-xs text-[var(--cb-muted)] hover:text-[var(--cb-text)]"
            >
              <RotateCcw className="size-3" />
              默认
            </Button>
          )}
        </div>

        {/* 浅/深色外观 */}
        <div className="space-y-1.5">
          <p className="text-xs font-medium text-[var(--cb-muted)]">
            外观模式
          </p>
          <SegmentedControl
            value={mode ?? (dark ? 'dark' : 'light')}
            onValueChange={(value) => {
              if (
                onModeChange &&
                (value === 'light' || value === 'dark' || value === 'system')
              ) {
                onModeChange(value);
                return;
              }
              onDarkChange(value === 'dark');
            }}
            size="sm"
            shape="rounded"
            className="w-full"
            aria-label="外观模式"
          >
            <SegmentedControlItem value="light" className="flex-1">
              <Sun className="size-3.5" />
              <span>浅色</span>
            </SegmentedControlItem>
            {onModeChange && (
              <SegmentedControlItem value="system" className="flex-1">
                <Monitor className="size-3.5" />
                <span>跟随系统</span>
              </SegmentedControlItem>
            )}
            <SegmentedControlItem value="dark" className="flex-1">
              <Moon className="size-3.5" />
              <span>深色</span>
            </SegmentedControlItem>
          </SegmentedControl>
        </div>

        {/* Corbel 4 套主题配色 */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs text-[var(--cb-muted)]">
            <span className="font-medium">主题配色</span>
            <span>{currentPalette.name}</span>
          </div>
          <div
            role="radiogroup"
            aria-label="主题配色"
            className="grid grid-cols-2 gap-1.5"
          >
            {THEME_PALETTES.map((item) => {
              const active = item.id === palette;
              return (
                <button
                  key={item.id}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  onClick={() => onPaletteChange(item.id)}
                  className={cn(
                    'flex cursor-pointer flex-col gap-1.5 rounded-xl p-2.5 text-start transition-colors',
                    active
                      ? 'bg-[var(--cb-primary-soft)] shadow-[inset_0_0_0_1.5px_var(--cb-primary)]'
                      : 'cb-well hover:bg-[var(--cb-line)]',
                  )}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="flex items-center -space-x-1">
                      {item.swatches.map((hex, i) => (
                        <span
                          key={hex}
                          aria-hidden="true"
                          style={{ backgroundColor: hex, zIndex: 3 - i }}
                          className="size-3.5 rounded-full ring-1 ring-white/75 dark:ring-black/35"
                        />
                      ))}
                    </span>
                    {active && (
                      <Check className="size-3.5 shrink-0 text-[var(--cb-primary)]" />
                    )}
                  </div>
                  <div className="min-w-0">
                    <p className="truncate text-xs font-semibold leading-4 text-[var(--cb-text)]">
                      {item.name}
                    </p>
                    <p className="mt-0.5 truncate text-xs leading-3.5 text-[var(--cb-muted)]">
                      {item.subtitle}
                    </p>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}
