import type { Sev } from './types';

export const sevClass: Record<Sev, string> = { critical: 'r', high: 'a', medium: 'y', low: 'b', info: 'dim' };
export const sevLabel: Record<Sev, string> = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' };

export function when(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export const score = (n: number) => n.toFixed(1);
export const pct = (n: number | null) => (n == null ? '–' : `${(n * 100).toFixed(0)}%`);

/** A block-character sparkline, e.g. ▂▄▆█. */
export function spark(values: number[]): string {
  if (!values.length) return '';
  const blocks = '▁▂▃▄▅▆▇█';
  const max = Math.max(...values, 1);
  return values.map((v) => blocks[Math.min(7, Math.round((v / max) * 7))]).join('');
}
