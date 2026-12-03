// The findings table's sorting and filtering, done with TanStack table-core (a headless engine), not by hand.
import {
  createTable, getCoreRowModel, getFilteredRowModel, getSortedRowModel,
  type ColumnDef, type SortingState, type Row,
} from '@tanstack/table-core';
import type { FindingRow, Sev } from './types';

export const SEV_ORDER: Record<Sev, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const findingColumns: ColumnDef<FindingRow>[] = [
  { id: 'rank', header: '#', accessorFn: (_r, i) => i, enableSorting: false },
  { id: 'score', header: 'SCORE', accessorKey: 'score', sortDescFirst: true },
  { id: 'severity', header: 'SEV', accessorFn: (r) => (r.kev ? -1 : SEV_ORDER[r.severity]), sortingFn: 'basic' },
  { id: 'title', header: 'FINDING', accessorKey: 'title' },
  { id: 'location', header: 'WHERE', accessorKey: 'location' },
  { id: 'age', header: 'AGE', accessorKey: 'age_days', sortDescFirst: true },
  { id: 'check', header: 'CHECK', accessorKey: 'check_id' },
  { id: 'epss', header: 'EPSS', accessorFn: (r) => r.epss ?? -1, sortDescFirst: true },
];

export interface FindingFilter {
  /** `all`, a website host, or `deps:<project>`. */
  site: string;
  severities: Sev[]; // empty = all
  kevOnly: boolean;
  source: 'all' | 'host' | 'dependency';
  query: string;
}

export const noFilter: FindingFilter = { site: 'all', severities: [], kevOnly: false, source: 'all', query: '' };

export function matches(r: FindingRow, f: FindingFilter): boolean {
  if (f.site !== 'all' && r.host !== f.site) return false;
  if (f.kevOnly && !r.kev) return false;
  if (f.severities.length && !f.severities.includes(r.severity)) return false;
  if (f.source !== 'all' && r.source !== f.source) return false;
  const q = f.query.trim().toLowerCase();
  if (q && !`${r.title} ${r.location} ${r.check_id} ${r.cve ?? ''}`.toLowerCase().includes(q)) return false;
  return true;
}

/** Rows after filtering and sorting. `sorting` empty keeps the server's "fix first" order. */
export function viewRows(data: FindingRow[], filter: FindingFilter, sorting: SortingState): FindingRow[] {
  const table = createTable<FindingRow>({
    data,
    columns: findingColumns,
    state: { sorting, columnPinning: { left: [], right: [] } } as never,
    onStateChange: () => {},
    renderFallbackValue: '',
    getCoreRowModel: getCoreRowModel(),
    getSortedRowModel: getSortedRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    globalFilterFn: (row: Row<FindingRow>) => matches(row.original, filter),
    getColumnCanGlobalFilter: () => true,
    enableGlobalFilter: true,
  });
  table.setOptions((o) => ({ ...o, state: { ...o.state, sorting, globalFilter: 'on' } }));
  return table.getRowModel().rows.map((r) => r.original);
}

/** Next sort state when a header is clicked: desc/asc/none cycle, one column at a time. */
export function nextSorting(cur: SortingState, id: string, descFirst = false): SortingState {
  const now = cur[0]?.id === id ? cur[0] : undefined;
  if (!now) return [{ id, desc: descFirst }];
  if (now.desc === descFirst) return [{ id, desc: !descFirst }];
  return [];
}
