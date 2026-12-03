// "Sites": every website in scope plus every audited package project, with their open findings summarised.
// The Findings and Recon screens work one site at a time.
import type { FindingRow, ProjectView, Sev, TargetRow } from './types';
import { barParts } from './format';

export interface Site {
  id: string; // host, or deps:<project>
  name: string;
  kind: 'website' | 'project';
  target: TargetRow | null;
  open: number;
  critical: number; high: number; medium: number; low: number;
  kev: number;
  newCount: number;
  worst: Sev | null;
  bar: { c: string; h: string; m: string; l: string };
}

const ORDER: Sev[] = ['critical', 'high', 'medium', 'low', 'info'];

export function buildSites(targets: TargetRow[], findings: FindingRow[], projects: ProjectView[] = []): Site[] {
  const mk = (id: string, name: string, kind: Site['kind'], target: TargetRow | null): Site => {
    const mine = findings.filter((f) => f.host === id);
    const n = (s: Sev) => mine.filter((f) => f.severity === s).length;
    const worst = ORDER.find((s) => mine.some((f) => f.severity === s)) ?? null;
    const [c, h, m, l] = [n('critical'), n('high'), n('medium'), n('low') + n('info')];
    return { id, name, kind, target, open: mine.length, critical: c, high: h, medium: m, low: l, kev: mine.filter((f) => f.kev).length, newCount: mine.filter((f) => f.age_days <= 1).length, worst, bar: barParts(c, h, m, l) };
  };
  const sites = targets.map((t) => mk(t.host, t.host, 'website', t));
  const projectNames = new Set<string>(projects.map((p) => p.project));
  findings.filter((f) => f.host.startsWith('deps:')).forEach((f) => projectNames.add(f.host.slice(5)));
  // hosts with findings that are no longer in the scope file still appear, so nothing is hidden
  const known = new Set(sites.map((s) => s.id));
  findings.filter((f) => !f.host.startsWith('deps:') && !known.has(f.host)).forEach((f) => { known.add(f.host); sites.push(mk(f.host, f.host, 'website', null)); });
  [...projectNames].sort().forEach((p) => sites.push(mk(`deps:${p}`, p, 'project', null)));
  return sites;
}

/** Most urgent first: exploited, then critical, high, then by open count. */
export function rankSites(sites: Site[]): Site[] {
  return [...sites].sort((a, b) => b.kev - a.kev || b.critical - a.critical || b.high - a.high || b.open - a.open || a.name.localeCompare(b.name));
}
