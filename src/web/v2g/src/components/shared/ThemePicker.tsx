import { Check, Monitor, Moon, Palette, Sun } from 'lucide-react';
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
import { THEME_PALETTES, getPaletteMeta, type ThemePaletteId } from '@/state/theme';
import { cn } from '@/lib/utils';

type ThemeMode = 'light' | 'dark' | 'system';

const MODES = [
  { value: 'light', label: '浅色', icon: Sun },
  { value: 'system', label: '跟随系统', icon: Monitor },
  { value: 'dark', label: '深色', icon: Moon },
] as const;

export function ThemePicker({ palette, onPaletteChange, mode, onModeChange, side = 'bottom', className }: {
  palette: ThemePaletteId;
  onPaletteChange: (next: ThemePaletteId) => void;
  mode: ThemeMode;
  onModeChange: (mode: ThemeMode) => void;
  /** 弹出的方向。 */
  side?: 'top' | 'right' | 'bottom';
  className?: string;
}) {
  return (
    <Popover>
      <Tooltip>
        <TooltipTrigger asChild>
          <PopoverTrigger asChild>
            <Button
              variant="ghost"
              size="icon-xs"
              aria-label={`主题配色：${getPaletteMeta(palette).name}`}
              className={className}
            >
              <Palette />
            </Button>
          </PopoverTrigger>
        </TooltipTrigger>
        <TooltipContent side={side}>主题配色</TooltipContent>
      </Tooltip>

      <PopoverContent
        aria-label="主题配色"
        side={side}
        align={side === 'right' ? 'end' : 'start'}
        sideOffset={8}
        className="w-[min(19.5rem,calc(100vw-1.5rem))] space-y-3 p-3.5"
      >
        <SegmentedControl
          value={mode}
          onValueChange={(value) => {
            if (value === 'light' || value === 'dark' || value === 'system') onModeChange(value);
          }}
          size="sm"
          shape="rounded"
          className="w-full"
          aria-label="外观模式"
        >
          {MODES.map(({ value, label, icon: Icon }) => (
            <SegmentedControlItem key={value} value={value} className="flex-1">
              <Icon className="size-3.5" />
              <span>{label}</span>
            </SegmentedControlItem>
          ))}
        </SegmentedControl>
        <div role="group" aria-label="配色" className="grid grid-cols-2 gap-1.5">
          {THEME_PALETTES.map((item) => {
            const active = item.id === palette;
            return (
              <button
                key={item.id}
                type="button"
                aria-pressed={active}
                onClick={() => onPaletteChange(item.id)}
                className={cn(
                  'flex cursor-pointer items-center gap-2 rounded-xl px-2.5 py-2 text-start transition-colors',
                  active
                    ? 'bg-[var(--cb-primary-soft)] shadow-[inset_0_0_0_1.5px_var(--cb-primary)]'
                    : 'cb-well hover:bg-[var(--cb-line)]',
                )}
              >
                <span className="flex items-center -space-x-1" aria-hidden="true">
                  {item.swatches.map((hex, i) => (
                    <span
                      key={hex}
                      style={{ backgroundColor: hex, zIndex: 3 - i }}
                      className="size-3.5 rounded-full ring-1 ring-white/75 dark:ring-black/35"
                    />
                  ))}
                </span>
                <span className="min-w-0 flex-1 truncate text-xs font-semibold text-[var(--cb-text)]">
                  {item.name}
                </span>
                {active && <Check className="size-3.5 shrink-0 text-[var(--cb-primary)]" aria-hidden="true" />}
              </button>
            );
          })}
        </div>
      </PopoverContent>
    </Popover>
  );
}
