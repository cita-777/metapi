import { useEffect, useId, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type ReactNode } from 'react';

type ModernSelectOption = {
  value: string;
  label: string;
  description?: string;
  disabled?: boolean;
  iconNode?: ReactNode;
  iconUrl?: string;
  iconText?: string;
};

type ModernSelectProps = {
  value: string;
  onChange: (value: string) => void;
  options: ModernSelectOption[];
  'data-testid'?: string;
  id?: string;
  'aria-label'?: string;
  'aria-describedby'?: string;
  placeholder?: string;
  disabled?: boolean;
  emptyLabel?: string;
  menuMaxHeight?: number;
  className?: string;
  size?: 'md' | 'sm';
  searchable?: boolean;
  searchPlaceholder?: string;
};

export default function ModernSelect({
  value,
  onChange,
  options,
  'data-testid': dataTestId,
  id,
  'aria-label': ariaLabel,
  'aria-describedby': ariaDescribedBy,
  placeholder = 'Select',
  disabled = false,
  emptyLabel = 'No options',
  menuMaxHeight = 280,
  className = '',
  size = 'md',
  searchable = false,
  searchPlaceholder = 'Search...',
}: ModernSelectProps) {
  const [open, setOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(-1);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const listboxId = useId();

  const selected = useMemo(
    () => options.find((item) => item.value === value),
    [options, value],
  );
  // Preserve the old button's visible name for callers without a field label.
  const accessibleLabel = ariaLabel || selected?.label || placeholder;

  const visibleOptions = useMemo(() => {
    const query = searchQuery.trim().toLowerCase();
    if (!searchable || !query) return options;

    return options.filter((item) => {
      const haystack = [
        item.label,
        item.description,
        item.value,
      ]
        .filter((value): value is string => typeof value === 'string' && value.trim().length > 0)
        .join(' ')
        .toLowerCase();
      return haystack.includes(query);
    });
  }, [options, searchQuery, searchable]);

  const openMenu = (fromEnd = false) => {
    const selectedIndex = visibleOptions.findIndex((item) => item.value === value && !item.disabled);
    const enabled = visibleOptions.map((item, index) => item.disabled ? -1 : index).filter((index) => index >= 0);
    setActiveIndex(selectedIndex >= 0 ? selectedIndex : (fromEnd ? enabled.at(-1) : enabled[0]) ?? -1);
    setOpen(true);
  };

  const selectOption = (item: ModernSelectOption) => {
    if (disabled || item.disabled) return;
    onChange(item.value);
    setOpen(false);
    triggerRef.current?.focus();
  };

  const handleKeyDown = (event: ReactKeyboardEvent<HTMLElement>) => {
    if (disabled || event.nativeEvent?.isComposing || event.keyCode === 229) return;
    const searchInput = (event.target as HTMLElement | null)?.tagName === 'INPUT';
    if (event.key === 'Tab') {
      if (!(open && searchable && !searchInput && !event.shiftKey)) setOpen(false);
      return;
    }
    if (event.key === 'Escape') {
      if (open) { event.preventDefault(); event.stopPropagation(); setOpen(false); triggerRef.current?.focus(); }
      return;
    }
    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
      event.preventDefault();
      if (!open) { openMenu(event.key === 'ArrowUp'); return; }
      const enabled = visibleOptions.map((item, index) => item.disabled ? -1 : index).filter((index) => index >= 0);
      const position = enabled.indexOf(activeIndex);
      const step = event.key === 'ArrowDown' ? 1 : -1;
      setActiveIndex(enabled.length ? enabled[position < 0 ? (step > 0 ? 0 : enabled.length - 1) : (position + step + enabled.length) % enabled.length] : -1);
    } else if (open && !searchInput && (event.key === 'Home' || event.key === 'End')) {
      event.preventDefault();
      const enabled = visibleOptions.map((item, index) => item.disabled ? -1 : index).filter((index) => index >= 0);
      setActiveIndex((event.key === 'Home' ? enabled[0] : enabled.at(-1)) ?? -1);
    } else if (event.key === 'Enter' || (!searchInput && event.key === ' ')) {
      event.preventDefault();
      if (!open) openMenu();
      else if (visibleOptions[activeIndex]) selectOption(visibleOptions[activeIndex]);
    }
  };

  useEffect(() => {
    if (open && activeIndex >= 0 && typeof document !== 'undefined') {
      document.getElementById(`${listboxId}-${activeIndex}`)?.scrollIntoView?.({ block: 'nearest' });
    }
  }, [activeIndex, listboxId, open]);

  useEffect(() => {
    if (!open) return;
    if (typeof document === 'undefined') return;

    const handleOutsideClick = (event: MouseEvent) => {
      if (!rootRef.current) return;
      if (!rootRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    };

    const handleEscape = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (event.key === 'Escape') { setOpen(false); triggerRef.current?.focus(); }
    };

    document.addEventListener('mousedown', handleOutsideClick);
    document.addEventListener('keydown', handleEscape);
    return () => {
      document.removeEventListener('mousedown', handleOutsideClick);
      document.removeEventListener('keydown', handleEscape);
    };
  }, [open]);

  useEffect(() => {
    if (disabled) setOpen(false);
  }, [disabled]);

  useEffect(() => {
    if (!open && searchQuery) {
      setSearchQuery('');
    }
  }, [open, searchQuery]);

  const renderOptionIcon = (item: ModernSelectOption) => {
    if (item.iconNode) {
      return item.iconNode;
    }
    if (item.iconUrl) {
      return <img className="modern-select-option-icon" src={item.iconUrl} alt="" loading="lazy" />;
    }
    if (item.iconText) {
      return <span className="modern-select-option-icon-text">{item.iconText}</span>;
    }
    return null;
  };

  return (
    <div
      ref={rootRef}
      data-testid={dataTestId}
      className={`modern-select ${open ? 'is-open' : ''} ${disabled ? 'is-disabled' : ''} ${size === 'sm' ? 'is-sm' : ''} ${className}`.trim()}
    >
      <button
        ref={triggerRef}
        id={id}
        type="button"
        role="combobox"
        aria-label={accessibleLabel}
        aria-describedby={ariaDescribedBy}
        aria-haspopup="listbox"
        aria-controls={listboxId}
        aria-activedescendant={open && activeIndex >= 0 ? `${listboxId}-${activeIndex}` : undefined}
        className="modern-select-trigger"
        onClick={() => {
          if (!disabled) { if (open) setOpen(false); else openMenu(); }
        }}
        onKeyDown={handleKeyDown}
        aria-expanded={open}
        disabled={disabled}
      >
        <span className={`modern-select-value ${selected ? '' : 'is-placeholder'}`.trim()}>
          {selected ? (
            <span className="modern-select-value-content">
              {renderOptionIcon(selected)}
              <span>{selected.label}</span>
            </span>
          ) : (
            placeholder
          )}
        </span>
        <svg
          className="modern-select-chevron"
          width="14"
          height="14"
          fill="none"
          viewBox="0 0 24 24"
          stroke="currentColor"
        >
          <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M19 9l-7 7-7-7" />
        </svg>
      </button>

      <div aria-hidden={!open} className="modern-select-panel" style={{ maxHeight: menuMaxHeight }}>
        {searchable && (
          <div className="modern-select-search-shell">
            <input
              type="text"
              value={searchQuery}
              onChange={(event) => { setSearchQuery(event.target.value); setActiveIndex(-1); }}
              onKeyDown={handleKeyDown}
              tabIndex={open ? 0 : -1}
              aria-label={searchPlaceholder}
              aria-controls={listboxId}
              aria-activedescendant={open && activeIndex >= 0 ? `${listboxId}-${activeIndex}` : undefined}
              placeholder={searchPlaceholder}
              className="modern-select-search-input"
            />
          </div>
        )}

        <div id={listboxId} role="listbox" aria-label={accessibleLabel}>
          {visibleOptions.length === 0 ? (
            <div className="modern-select-empty">{emptyLabel}</div>
          ) : (
            visibleOptions.map((item, index) => {
              const active = item.value === value;
              return (
                <button
                  key={item.value}
                  id={`${listboxId}-${index}`}
                  type="button"
                  role="option"
                  aria-selected={active}
                  tabIndex={-1}
                  className={`modern-select-option ${active ? 'is-active' : ''} ${open && activeIndex === index ? 'is-focused' : ''} ${item.disabled ? 'is-disabled' : ''}`.trim()}
                  onClick={() => selectOption(item)}
                  disabled={item.disabled}
                >
                  <div className="modern-select-option-main">
                    {renderOptionIcon(item)}
                    <div style={{ minWidth: 0 }}>
                      <div className="modern-select-option-label">{item.label}</div>
                      {item.description && (
                        <div className="modern-select-option-desc">{item.description}</div>
                      )}
                    </div>
                  </div>
                  {active && (
                    <svg width="14" height="14" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                      <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M5 13l4 4L19 7" />
                    </svg>
                  )}
                </button>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
