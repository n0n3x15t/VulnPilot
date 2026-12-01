import { describe, expect, it } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { FINDINGS } from './mock';
import { noFilter, nextSorting, viewRows } from './table';

describe('findings table', () => {
  it('keeps the server order with no sorting and no filter', () => {
    expect(viewRows(FINDINGS, noFilter, []).map((r) => r.key)).toEqual(FINDINGS.map((r) => r.key));
  });
  it('filters by severity, KEV, source and text', () => {
    expect(viewRows(FINDINGS, { ...noFilter, kevOnly: true }, []).every((r) => r.kev)).toBe(true);
    expect(viewRows(FINDINGS, { ...noFilter, severities: ['high'] }, []).every((r) => r.severity === 'high')).toBe(true);
    expect(viewRows(FINDINGS, { ...noFilter, source: 'dependency' }, []).every((r) => r.source === 'dependency')).toBe(true);
    expect(viewRows(FINDINGS, { ...noFilter, query: 'LODASH' }, []).map((r) => r.key)).toEqual(['l1']);
    expect(viewRows(FINDINGS, { ...noFilter, query: 'cve-2021-3129' }, []).map((r) => r.key)).toEqual(['k2']);
  });
  it('sorts by score and age, and cycles the header state', () => {
    const byScoreDesc = viewRows(FINDINGS, noFilter, [{ id: 'score', desc: true }]).map((r) => r.score);
    expect(byScoreDesc).toEqual([...byScoreDesc].sort((a, b) => b - a));
    const byAge = viewRows(FINDINGS, noFilter, [{ id: 'age', desc: false }]).map((r) => r.age_days);
    expect(byAge).toEqual([...byAge].sort((a, b) => a - b));
    let s = nextSorting([], 'score', true);
    expect(s).toEqual([{ id: 'score', desc: true }]);
    s = nextSorting(s, 'score', true);
    expect(s).toEqual([{ id: 'score', desc: false }]);
    expect(nextSorting(s, 'score', true)).toEqual([]);
  });
});

describe('untrusted text', () => {
  it('never uses {@html} or innerHTML: scan output is rendered as escaped text only', () => {
    const walk = (d: string): string[] => readdirSync(d).flatMap((n) => {
      const p = join(d, n);
      return statSync(p).isDirectory() ? walk(p) : [p];
    });
    const offenders = walk('src')
      .filter((p) => /\.(svelte|ts)$/.test(p) && !p.endsWith('.test.ts'))
      .filter((p) => /\{@html|innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(readFileSync(p, 'utf8')));
    expect(offenders).toEqual([]);
  });
});
