import type { FindingRow, Sev } from './types';

export const sevLabel: Record<Sev, string> = { critical: 'CRIT', high: 'HIGH', medium: 'MED', low: 'LOW', info: 'INFO' };

/** CSS class for a severity badge; exploited (KEV) wins over the severity. */
export const sevCls = (sev: Sev, kev = false) => (kev ? 'kev' : sev);
export const sevText = (sev: Sev, kev = false) => (kev ? 'KEV' : sevLabel[sev]);

export function when(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (n: number) => String(n).padStart(2, '0');
  const today = new Date();
  const sameDay = d.toDateString() === today.toDateString();
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  return sameDay ? `today ${p(d.getHours())}:${p(d.getMinutes())}` : `${p(d.getDate())} ${months[d.getMonth()]} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function duration(a: string, b: string): string {
  const ms = new Date(b).getTime() - new Date(a).getTime();
  if (!Number.isFinite(ms) || ms < 0) return '–';
  const s = Math.round(ms / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`;
}

export const score = (n: number) => n.toFixed(1);
export const pct = (n: number | null | undefined) => (n == null ? '–' : `${Math.round(n * 100)}%`);
export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Path part of a finding for a per-site view (deps findings show the package). */
export const pathOf = (r: FindingRow) => (r.source === 'dependency' ? r.endpoint : r.endpoint || '/');

/** Widths (as %) for a 4-part severity bar. */
export function barParts(c: number, h: number, m: number, l: number) {
  const t = c + h + m + l;
  const w = (n: number) => (t ? `${(n / t) * 100}%` : '0%');
  return { c: w(c), h: w(h), m: w(m), l: w(l) };
}
