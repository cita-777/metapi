import type { ReactNode } from 'react';

export function FilterChip({
  active,
  label,
  count,
  icon,
  onClick,
}: {
  active: boolean;
  label: string;
  count?: number;
  icon?: ReactNode;
  onClick: () => void;
}) {
  return (
    <button
      type="button"
      className={`filter-chip ${active ? 'active' : ''}`}
      onClick={onClick}
    >
      {icon ? <span className="filter-chip-icon">{icon}</span> : null}
      <span className="filter-chip-label">{label}</span>
      {count !== undefined ? <span className="filter-chip-count">{count}</span> : null}
    </button>
  );
}

export function FilterRow({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="route-filter-row">
      <span className="route-filter-row-label">{label}</span>
      <div className="route-filter-row-chips">{children}</div>
    </div>
  );
}
