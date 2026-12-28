/* BOM reports: the Download button on Software components, AI Components, Crypto Assets, the
 * Applications list, an application's page and an endpoint's BOM tab. It opens a dialog with ready-made reports and a Custom tab. CSV files are
 * saved at once; a PDF opens as a preview with Print / Save as PDF. Same design as the Download
 * button in Vulnerability Management.
 * Every number comes from the functions the pages use, so a report matches the page. */
import { useEffect, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Download, FileText, Printer, Table2, X } from 'lucide-react';
import { toast } from 'sonner';
import {
  aiComponents, aiFocus, appFocus, appQbom, aiKindLabel, aiModelOrVersion, aiPriority, aiRefsOf, appById, appSummary, appsOnEndpoint,
  cryptoAssets, cve, endpointIdOf, isLicenceRisk, listApps, officeOf, placesOfSoftware, saveFile,
  softwareComponents, softwareFocus, softwarePriority,
} from './bomDeps';

type ListKind = 'software' | 'ai' | 'crypto';
type OneKind = 'endpoint' | 'app';
export type Kind = ListKind | OneKind | 'apps'; // 'apps' is the Applications list
const isList = (k: Kind): k is ListKind => k === 'software' || k === 'ai' || k === 'crypto';
const isOne = (k: Kind): k is OneKind => k === 'endpoint' || k === 'app';
type Format = 'pdf' | 'csv';
const LEVELS = ['P0', 'P1', 'P2', 'P3', 'P4'];
const NONE = 'none'; // a component with nothing to act on has no priority
type Opt = { format: Format; sections: string[]; dataset: string; prios: string[]; scope: Scope | null; limit?: number; title: string };
type Scope = { by: OneKind; id: string }; // one endpoint, or one application
type Template = { id: string; label: string; sub: string; opt: Partial<Opt> & { format: Format } };

type Endpoint = { id: string; host: string; ip: string; os: string; office: string };
type Place = { app: any; ep: Endpoint | null; prio: string | null };
type Row = { kind: ListKind; id: string; name: string; raw: any; prio: string | null; why: string; places: Place[] };

// ── data ──
const rank = (p: string | null) => (p ? LEVELS.indexOf(p) : 9);
const most = (ps: (string | null)[]) => ps.reduce((a, b) => (rank(b) < rank(a) ? b : a), null as string | null);
const uniq = <T,>(xs: T[]) => [...new Set(xs)];
const endpointOf = (app: any): Endpoint | null =>
  app?.agent ? { id: endpointIdOf(app.agent), host: app.agent.hostName, ip: app.agent.ipAddress, os: app.agent.os, office: officeOf(app.agent) } : null;

function rowsOf(kind: ListKind): Row[] {
  if (kind === 'software') return softwareComponents().map((c: any) => {
    const p = softwarePriority(c);
    const apps = uniq(placesOfSoftware(c).map((x: any) => x.product));
    return { kind, id: c.id, name: c.name, raw: c, prio: p?.level ?? null, why: p?.why ?? '', places: apps.map((app) => ({ app, ep: endpointOf(app), prio: p?.level ?? null })) };
  });
  if (kind === 'ai') {
    const scanned = listApps().filter((a: any) => a.source === 'Agent' && a.scanState !== 'Queued').map((app: any) => ({ app, refs: new Set(aiRefsOf(app.id)) }));
    return aiComponents().filter((c: any) => !c.excluded).map((c: any) => {
      const p = aiPriority(c);
      return { kind, id: c.id, name: c.name, raw: c, prio: p?.level ?? null, why: p?.why ?? '', places: scanned.filter((x: any) => x.refs.has(c.ref)).map((x: any) => ({ app: x.app, ep: endpointOf(x.app), prio: p?.level ?? null })) };
    });
  }
  return cryptoAssets().map((c: any) => ({
    kind, id: c.id, name: c.name, raw: c, prio: c.urgency ?? null, why: c.findings.find((f: any) => f.urgency === c.urgency)?.why ?? '',
    // A crypto asset can be more urgent in one application than in another.
    places: uniq(c.findings.map((f: any) => f.appId as string)).map((id) => {
      const app = appById(id);
      return { app, ep: endpointOf(app), prio: most(c.findings.filter((f: any) => f.appId === id).map((f: any) => f.urgency ?? null)) };
    }),
  }));
}
const byUrgency = (a: Row, b: Row) => rank(a.prio) - rank(b.prio) || cvesOf(b).length - cvesOf(a).length || b.places.length - a.places.length || a.name.localeCompare(b.name);
/** The same rows as seen from one endpoint or application: only that place counts, and crypto takes its priority. */
const within = (rows: Row[], { by, id }: Scope): Row[] => rows.flatMap((r) => {
  const places = r.places.filter((p) => (by === 'app' ? p.app.id : p.ep?.id) === id);
  if (!places.length) return [];
  const prio = r.kind === 'crypto' ? most(places.map((p) => p.prio)) : r.prio;
  const apps = new Set(places.map((p) => p.app.id));
  const why = r.kind === 'crypto' ? r.raw.findings.find((f: any) => apps.has(f.appId) && f.urgency === prio)?.why ?? '' : r.why;
  return [{ ...r, places, prio, why }];
});
const pick = (rows: Row[], o: Opt) => (o.scope ? within(rows, o.scope) : rows).filter((r) => o.prios.includes(r.prio ?? NONE)).sort(byUrgency);
const endpointsIn = (rows: Row[]): Endpoint[] => {
  const m = new Map<string, Endpoint>();
  for (const r of rows) for (const p of r.places) if (p.ep) m.set(p.ep.id, p.ep);
  return [...m.values()].sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }));
};
const appsIn = (rows: Row[]): any[] => uniq(rows.flatMap((r) => r.places.map((p) => p.app))).sort((a, b) => a.id.localeCompare(b.id));
const cvesOf = (r: Row): string[] => (r.kind === 'software' ? r.raw.cves : r.kind === 'ai' ? r.raw.cves.map((x: any) => x.id) : []);
const epCount = (r: Row) => uniq(r.places.filter((p) => p.ep).map((p) => p.ep!.id)).length;
const versionOf = (r: Row): string => (r.kind === 'software' ? r.raw.version : r.kind === 'ai' ? aiModelOrVersion(r.raw) ?? '' : [r.raw.algorithm, r.raw.size === 'Not reported' ? '' : r.raw.size].filter(Boolean).join(' · '));
const actionOf = (r: Row): string =>
  r.kind === 'software' ? (r.raw.fixVersion ? `Upgrade to ${r.raw.fixVersion}` : cvesOf(r).length ? 'No fix yet' : '')
    : r.kind === 'ai' ? (r.raw.lifecycleLabel.startsWith('Deprecated') ? r.raw.lifecycleLabel : r.raw.worst ? 'Review findings' : '')
      : r.raw.scope === 'in' && r.raw.replace ? `Replace with ${r.raw.replace}` : '';

// ── formatting ──
const num = (n: number) => n.toLocaleString();
const today = () => { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };
const stamp = () => new Date().toLocaleString('en-US', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const slug = (s: string) => s.replace(/[^A-Za-z0-9.]+/g, '-').replace(/^-|-$/g, '').toLowerCase();
const NOUN: Record<ListKind, { page: string; one: string; many: string }> = {
  software: { page: 'Software components', one: 'component', many: 'components' },
  ai: { page: 'AI Components', one: 'AI component', many: 'AI components' },
  crypto: { page: 'Crypto Assets', one: 'crypto asset', many: 'crypto assets' },
};
const TYPE: Record<ListKind, string> = { software: 'Software', crypto: 'Crypto', ai: 'AI' };

// ── CSV ──
const cell = (v: unknown) => {
  const raw = v == null ? '' : Array.isArray(v) ? v.join('; ') : String(v);
  const s = typeof v !== 'number' && /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw; // never let a spreadsheet run a cell
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};
const byApp = (a: unknown[], b: unknown[]) => String(a[EP_COLS.length]).localeCompare(String(b[EP_COLS.length])); // keeps the order inside an application
const saveCSV = (name: string, head: string[], rows: unknown[][]) => {
  saveFile(`${name}.csv`, '\uFEFF' + [head, ...rows].map((r) => r.map(cell).join(',')).join('\r\n'), 'text/csv;charset=utf-8');
  return rows.length;
};
const yes = (b: unknown) => (b ? 'Yes' : 'No');
const COLS: Record<ListKind, [string, (r: Row) => unknown][]> = {
  software: [
    ['Component ID', (r) => r.id], ['Component', (r) => r.name], ['Version', (r) => r.raw.version], ['Ecosystem', (r) => r.raw.ecosystem], ['PURL', (r) => r.raw.purl],
    ['License', (r) => r.raw.license], ['Licence risk', (r) => yes(isLicenceRisk(r.raw))], ['Priority', (r) => r.prio ?? ''], ['Priority reason', (r) => r.why],
    ['Vulnerabilities', (r) => r.raw.vulnerabilities], ['Worst severity', (r) => (r.raw.topSeverity === 'None' ? '' : r.raw.topSeverity)], ['CISA KEV', (r) => yes(r.raw.kev)], ['CVE IDs', (r) => r.raw.cves], ['Fix version', (r) => r.raw.fixVersion ?? ''],
  ],
  ai: [
    ['Component ID', (r) => r.id], ['Component', (r) => r.name], ['Component type', (r) => aiKindLabel(r.raw.kind)], ['Model ID / Version', (r) => aiModelOrVersion(r.raw) ?? ''], ['Provider', (r) => r.raw.provider ?? ''],
    ['Hosted', (r) => yes(r.raw.hosted)], ['Lifecycle', (r) => r.raw.lifecycleLabel], ['Priority', (r) => r.prio ?? ''], ['Priority reason', (r) => r.why],
    ['Findings', (r) => r.raw.cves.length + r.raw.risks.length], ['Worst severity', (r) => r.raw.worst ?? ''], ['CVE IDs', (r) => cvesOf(r)], ['Risk IDs', (r) => r.raw.risks.map((x: any) => x.id)],
  ],
  crypto: [
    ['Crypto Asset ID', (r) => r.id], ['Asset', (r) => r.name], ['Type', (r) => r.raw.type], ['Algorithm', (r) => r.raw.algorithm ?? 'Not reported'], ['Used for', (r) => r.raw.usedFor], ['Key size', (r) => r.raw.size],
    ['Quantum status', (r) => r.raw.status], ['Classically weak', (r) => yes(r.raw.weak)], ['Replace with', (r) => (r.raw.scope === 'in' ? r.raw.replace ?? '' : '')], ['Priority', (r) => r.prio ?? ''], ['Priority reason', (r) => r.why],
  ],
};
const EP_COLS: [string, (e: Endpoint) => unknown][] = [['Endpoint ID', (e) => e.id], ['Host name', (e) => e.host], ['IP address', (e) => e.ip], ['OS', (e) => e.os]];
const APP_COLS: [string, (a: any) => unknown][] = [['Application ID', (a) => a.id], ['Application', (a) => a.name], ['BOM source', (a) => (a.source === 'Ingest' ? 'Uploaded BOM' : 'Endpoint scan')], ['Scan path', (a) => a.scanPath ?? '']];
const placeCols = (p: Place) => [...EP_COLS.map(([, f]) => (p.ep ? f(p.ep) : '')), ...APP_COLS.map(([, f]) => f(p.app))];

function csvList(kind: ListKind, rows: Row[], name: string) {
  const cols = COLS[kind];
  return saveCSV(name, [...cols.map(([h]) => h), 'Applications', 'Endpoints', 'Application names', 'Endpoint names'],
    rows.map((r) => [...cols.map(([, f]) => f(r)), r.places.length, epCount(r), r.places.map((p) => p.app.name), uniq(r.places.filter((p) => p.ep).map((p) => `${p.ep!.id} ${p.ep!.host}`))]));
}
/** One row per component and application. By endpoint, applications from an uploaded BOM are left out: they have no endpoint. */
function csvByPlace(kind: ListKind, rows: Row[], by: OneKind, name: string) {
  const cols = COLS[kind];
  const own = (r: Row, p: Place): Row => (p.prio === r.prio ? r : { ...r, prio: p.prio, why: r.raw.findings?.find((f: any) => f.appId === p.app.id && f.urgency === p.prio)?.why ?? '' });
  const groups: Scope[] = by === 'app' ? appsIn(rows).map((a) => ({ by, id: a.id })) : endpointsIn(rows).map((e) => ({ by, id: e.id }));
  return saveCSV(name, [...EP_COLS.map(([h]) => h), ...APP_COLS.map(([h]) => h), ...cols.map(([h]) => h)],
    groups.flatMap((g) => within(rows, g).sort(byUrgency).flatMap((r) => r.places.map((p) => [...placeCols(p), ...cols.map(([, f]) => f(own(r, p)))]))));
}
const vulnRows = (rows: Row[]) => rows.filter((r) => r.kind !== 'crypto').flatMap((r) => cvesOf(r).flatMap((id) => {
  const own = r.kind === 'ai' ? r.raw.cves.find((x: any) => x.id === id) : null;
  const a = cve(id);
  const sev = a?.severity ?? (own?.severity ? own.severity[0].toUpperCase() + own.severity.slice(1) : '');
  return [{ id, sev, cvss: a?.cvss ?? null, kev: !!a?.kev, title: a?.title ?? own?.title ?? '', published: a?.published ?? '', row: r, fix: r.kind === 'software' ? r.raw.fixVersion ?? '' : own?.fixedVersion ?? '' }];
})).sort((a, b) => ['Critical', 'High', 'Medium', 'Low', ''].indexOf(a.sev) - ['Critical', 'High', 'Medium', 'Low', ''].indexOf(b.sev) || (b.cvss ?? 0) - (a.cvss ?? 0) || a.id.localeCompare(b.id));

// ── what each page offers ──
const sectionsOf = (k: Kind): [string, string][] => (k === 'apps'
  ? [['summary', 'Summary'], ['list', 'Application list'], ['details', 'One section per application']]
  : isOne(k)
  ? [['details', k === 'app' ? 'Application details' : 'Endpoint details'], ['summary', 'Summary'], ...(k === 'app' ? [] : [['apps', 'Applications'] as [string, string]]), ['software', 'Software components'], ['crypto', 'Crypto assets'], ['ai', 'AI components'], ['vulns', 'Vulnerabilities']]
  : [['summary', 'Summary'], ['list', k === 'crypto' ? 'Crypto asset list' : 'Component list'], ['endpoints', 'By endpoint'], ['apps', 'By application']]);
const datasetsOf = (k: Kind): [string, string][] => (k === 'apps'
  ? [['list', 'Application list'], ['all', 'All components'], ['software', 'Software'], ['crypto', 'Crypto'], ['ai', 'AI'], ['vulns', 'Vulnerabilities']]
  : isOne(k)
  ? [['all', 'All components'], ['software', 'Software'], ['crypto', 'Crypto'], ['ai', 'AI'], ['vulns', 'Vulnerabilities']]
  : [['list', k === 'crypto' ? 'Crypto asset list' : 'Component list'], ['endpoints', 'Per endpoint'], ['apps', 'Per application']]);
const CAP: Record<ListKind, string> = { software: 'Software component', ai: 'AI component', crypto: 'Crypto asset' };
const templatesOf = (k: Kind): Template[] => {
  if (k === 'apps') return [
    { id: 'summary', label: 'Applications summary', sub: 'Totals and one row per application: BOM source, component counts, highest priority and last BOM', opt: { format: 'pdf', sections: ['summary', 'list'], title: 'Applications summary' } },
    { id: 'details', label: 'Per application report', sub: 'One section per application: its totals and 10 most urgent software, crypto and AI components', opt: { format: 'pdf', sections: ['details'], limit: 10, title: 'BOM report per application' } },
    { id: 'list', label: 'Application list', sub: 'Every application, one row each, with every column on the page', opt: { format: 'csv', dataset: 'list' } },
    { id: 'all', label: 'All components', sub: 'Software, crypto and AI of every application in one sheet, one row per application and component', opt: { format: 'csv', dataset: 'all' } },
    { id: 'vulns', label: 'Vulnerabilities', sub: 'One row per application, CVE and component, with severity, CISA KEV and fix version', opt: { format: 'csv', dataset: 'vulns' } },
  ];
  if (isOne(k)) {
    const what = k === 'app' ? 'application' : 'endpoint', What = k === 'app' ? 'Application' : 'Endpoint';
    return [
      { id: 'summary', label: `${What} summary`, sub: `${What} details, totals${k === 'app' ? '' : ', applications'} and the 10 most urgent of each component type`, opt: { format: 'pdf', sections: ['details', 'summary', 'apps', 'software', 'crypto', 'ai'], limit: 10, title: `${What} BOM summary` } },
      { id: 'full', label: `Full ${what} report`, sub: `Every software, crypto and AI component ${k === 'app' ? 'in this application' : 'on this endpoint'}, and every vulnerability`, opt: { format: 'pdf', sections: sectionsOf(k).map(([v]) => v), title: `${What} BOM report` } },
      { id: 'all', label: 'All components', sub: `Software, crypto and AI in one sheet, one row per component${k === 'app' ? '' : ' and application'}`, opt: { format: 'csv', dataset: 'all' } },
      { id: 'vulns', label: 'Vulnerabilities', sub: 'One row per CVE and component, with severity, CISA KEV and fix version', opt: { format: 'csv', dataset: 'vulns' } },
    ];
  }
  const n = NOUN[k];
  const extra = k === 'software' ? 'CVEs, fix version, license' : k === 'ai' ? 'provider, lifecycle, findings' : 'algorithm, quantum status, replacement';
  return [
    { id: 'summary', label: `${CAP[k]} summary`, sub: `Totals and the 50 most urgent ${n.many}`, opt: { format: 'pdf', sections: ['summary', 'list'], limit: 50, title: `${CAP[k]} summary` } },
    { id: 'endpoints', label: 'Per endpoint report', sub: `One section per endpoint: its applications, totals and 25 most urgent ${n.many}`, opt: { format: 'pdf', sections: ['endpoints'], limit: 25, title: `${CAP[k]}s per endpoint` } },
    { id: 'apps', label: 'Per application report', sub: `One section per application: its totals and 25 most urgent ${n.many}`, opt: { format: 'pdf', sections: ['apps'], limit: 25, title: `${CAP[k]}s per application` } },
    { id: 'action', label: 'Needs action', sub: `Only ${n.many} with a priority, most urgent first`, opt: { format: 'pdf', sections: ['summary', 'list'], prios: LEVELS, title: `${CAP[k]}s that need action` } },
    { id: 'list', label: `${CAP[k]} list`, sub: `Every ${n.one}, one row each: priority, ${extra}, applications and endpoints`, opt: { format: 'csv', dataset: 'list' } },
    { id: 'endpoints-csv', label: 'Per endpoint list', sub: `One row per endpoint, application and ${n.one}`, opt: { format: 'csv', dataset: 'endpoints' } },
    { id: 'apps-csv', label: 'Per application list', sub: `One row per application and ${n.one}, uploaded BOMs included`, opt: { format: 'csv', dataset: 'apps' } },
  ];
};
const fill = (k: Kind, o: Partial<Opt> & { format: Format }): Opt => ({ sections: sectionsOf(k).map(([v]) => v), dataset: datasetsOf(k)[0][0], prios: [...LEVELS, NONE], scope: null, title: 'Custom report', ...o });

// ── the printable report (inline styles, so it prints the same whatever the page's CSS holds) ──
const INK = '#364658', MUTE = '#7B8FA5', LINE = '#E5E7EB';
const PCOL: Record<string, [string, string]> = { P0: ['#7A271A', '#FEE4E2'], P1: ['#B42318', '#FEF3F2'], P2: ['#C4320A', '#FFF4ED'], P3: ['#B54708', '#FFFAEB'], P4: ['#475467', '#F2F4F7'] };
const Pr = ({ p }: { p: string | null }) => (p ? <span style={{ color: PCOL[p][0], background: PCOL[p][1], borderRadius: 3, padding: '1px 6px', fontSize: 10.5, fontWeight: 600 }}>{p}</span> : <span style={{ color: '#9CA3AF' }}>—</span>);
const H = ({ children }: { children: ReactNode }) => <h2 style={{ margin: '22px 0 8px', paddingBottom: 4, borderBottom: `1px solid ${LINE}`, fontSize: 13.5, fontWeight: 600, breakAfter: 'avoid' }}>{children}</h2>;
const Kpis = ({ items }: { items: [string, number, boolean?][] }) => (
  <div style={{ display: 'grid', gridTemplateColumns: `repeat(${items.length}, minmax(0, 1fr))`, gap: 8, breakInside: 'avoid' }}>
    {items.map(([l, v, red]) => (
      <div key={l} style={{ borderRadius: 6, padding: '8px 10px', background: red && v ? '#FEF3F2' : '#F5F7FA' }}>
        <div style={{ fontSize: 10.5, color: red && v ? '#B42318' : MUTE }}>{l}</div>
        <div style={{ fontSize: 17, fontWeight: 600, color: red && v ? '#B42318' : INK }}>{num(v)}</div>
      </div>
    ))}
  </div>
);
const Split = ({ rows }: { rows: Row[] }) => {
  const n = (p: string | null) => rows.filter((r) => r.prio === p).length;
  return (
    <div style={{ marginTop: 8, display: 'flex', flexWrap: 'wrap', gap: 14, fontSize: 11, color: MUTE }}>
      {LEVELS.map((p) => <span key={p}><b style={{ color: PCOL[p][0] }}>{p}</b> {num(n(p))}</span>)}
      <span>No priority {num(n(null))}</span>
    </div>
  );
};
function Table({ head, rows, widths }: { head: string[]; rows: ReactNode[][]; widths: (string | undefined)[] }) {
  if (!rows.length) return <p style={{ fontSize: 11.5, color: '#9CA3AF', margin: 0 }}>None.</p>;
  return (
    <table style={{ width: '100%', tableLayout: 'fixed', borderCollapse: 'collapse', fontSize: 11 }}>
      <colgroup>{widths.map((w, i) => <col key={i} style={w ? { width: w } : undefined} />)}</colgroup>
      <thead><tr>{head.map((h) => <th key={h} style={{ textAlign: 'left', padding: '4px 6px', borderBottom: '1px solid #D0D5DD', fontWeight: 600, color: '#475467' }}>{h}</th>)}</tr></thead>
      <tbody>{rows.map((r, i) => <tr key={i} style={{ breakInside: 'avoid' }}>{r.map((c, j) => <td key={j} style={{ padding: '4px 6px', borderBottom: '1px solid #F2F4F7', verticalAlign: 'top', overflowWrap: 'anywhere' }}>{c}</td>)}</tr>)}</tbody>
    </table>
  );
}
const Sub = ({ children }: { children: ReactNode }) => <div style={{ fontSize: 10, color: MUTE }}>{children}</div>;
const Capped = ({ rows, limit, children }: { rows: Row[]; limit?: number; children: (r: Row[]) => ReactNode }) => (
  <>{children(limit ? rows.slice(0, limit) : rows)}{limit && rows.length > limit ? <p style={{ margin: '4px 0 0', fontSize: 10.5, color: MUTE }}>Showing {num(limit)} of {num(rows.length)}. The CSV has the full list.</p> : null}</>
);
type Where = 'counts' | 'apps' | 'none'; // the last columns: how many places, which applications, or nothing
function RowTable({ kind, rows, where }: { kind: ListKind; rows: Row[]; where: Where }) {
  const last = where === 'counts' ? ['Apps', 'Endpoints'] : where === 'apps' ? ['Application'] : [];
  const lastW = where === 'counts' ? ['42px', '64px'] : where === 'apps' ? ['18%'] : [];
  const tail = (r: Row): ReactNode[] => (where === 'counts' ? [r.places.length, epCount(r)] : where === 'apps' ? [r.places.map((p) => p.app.name).join(', ')] : []);
  if (kind === 'software') return <Table head={['Component', 'Version', 'Priority', 'CVEs', 'Fix version', 'License', ...last]} widths={[undefined, '13%', '54px', '42px', '13%', '15%', ...lastW]}
    rows={rows.map((r) => [<>{r.name}<Sub>{r.id} · {r.raw.ecosystem}{r.raw.kev ? ' · CISA KEV' : ''}</Sub></>, r.raw.version, <Pr p={r.prio} />, r.raw.vulnerabilities || '—', r.raw.fixVersion ?? '—', r.raw.license, ...tail(r)])} />;
  if (kind === 'ai') return <Table head={['Component', 'Model ID / Version', 'Priority', 'Provider', 'Lifecycle', 'Findings', ...last]} widths={[undefined, '16%', '54px', '11%', '20%', '58px', ...lastW]}
    rows={rows.map((r) => [<>{r.name}<Sub>{r.id} · {aiKindLabel(r.raw.kind)}</Sub></>, aiModelOrVersion(r.raw) ?? '—', <Pr p={r.prio} />, r.raw.provider || '—', r.raw.lifecycleLabel, r.raw.cves.length + r.raw.risks.length || '—', ...tail(r)])} />;
  return <Table head={['Asset', 'Type', 'Algorithm', 'Quantum status', 'Replace with', 'Priority', ...last]} widths={[undefined, '11%', '13%', '12%', '16%', '54px', ...lastW]}
    rows={rows.map((r) => [<>{r.name}<Sub>{r.id}</Sub></>, r.raw.type, versionOf(r) || 'Not reported', r.raw.status, (r.raw.scope === 'in' && r.raw.replace) || '—', <Pr p={r.prio} />, ...tail(r)])} />;
}
const urgent = (rows: Row[]) => rows.filter((r) => rank(r.prio) <= 1).length;
const kpisOf = (kind: ListKind, rows: Row[]): [string, number, boolean?][] => {
  const n = (f: (c: any) => boolean) => rows.filter((r) => f(r.raw)).length;
  if (kind === 'software') return [['Components', rows.length], ['P0 + P1', urgent(rows), true], ['Vulnerable', n(softwareFocus.vulnerable), true], ['Critical', n(softwareFocus.critical), true], ['Fix available', n(softwareFocus.fixable)], ['Licence risk', n(softwareFocus.licence)]];
  if (kind === 'ai') return [['AI components', rows.length], ['P0 + P1', urgent(rows), true], ['Deprecated', n(aiFocus.eol), true], ['Ends in 90 days', n(aiFocus.soon)], ['Hosted', n(aiFocus.hosted)], ['With findings', n(aiFocus.findings), true]];
  const st = (s: string) => n((c) => c.scope === 'in' && c.status === s);
  return [['Crypto assets', rows.length], ['P0 + P1', urgent(rows), true], ['Vulnerable', st('Vulnerable'), true], ['Hybrid', st('Hybrid')], ['Safe', st('Safe')], ['Needs review', st('Needs review')]];
};
const epLine = (e: Endpoint) => [e.ip, e.os, e.office].filter((x) => x && x !== '—').join(' · ');

const appLine = (a: any) => { const e = endpointOf(a); return [a.version !== '—' && `Version ${a.version}`, a.publisher, e ? `${e.id} ${e.host}` : 'Uploaded BOM', a.scanPath].filter(Boolean).join(' · '); };
const Group = ({ kind, rows, limit, where, title, sub }: { kind: ListKind; rows: Row[]; limit?: number; where: Where; title: string; sub: ReactNode }) => (
  <section>
    <H>{title}</H>
    <div style={{ marginBottom: 8, fontSize: 11, color: MUTE }}>{sub}</div>
    <Kpis items={kpisOf(kind, rows)} /><Split rows={rows} />
    <div style={{ height: 8 }} />
    <Capped rows={rows} limit={limit}>{(rs) => <RowTable kind={kind} rows={rs} where={where} />}</Capped>
  </section>
);

function ListReport({ kind, o }: { kind: ListKind; o: Opt }) {
  const rows = pick(rowsOf(kind), o);
  const n = NOUN[kind];
  return (
    <>
      {o.sections.includes('summary') && <><H>Summary</H><Kpis items={kpisOf(kind, rows)} /><Split rows={rows} /></>}
      {o.sections.includes('list') && <><H>{o.limit && rows.length > o.limit ? `${o.limit} most urgent ${n.many}` : `${CAP[kind]}s`}</H><Capped rows={rows} limit={o.limit}>{(rs) => <RowTable kind={kind} rows={rs} where="counts" />}</Capped></>}
      {o.sections.includes('endpoints') && <>
        {endpointsIn(rows).map((e) => {
          const mine = within(rows, { by: 'endpoint', id: e.id }).sort(byUrgency);
          const apps = appsIn(mine);
          return <Group key={e.id} kind={kind} rows={mine} limit={o.limit} where="apps" title={`${e.id} ${e.host}`} sub={<>{epLine(e)}<br />{apps.length === 1 ? 'Application' : 'Applications'}: {apps.map((a) => a.name).join(', ')}</>} />;
        })}
        {!endpointsIn(rows).length && <p style={{ fontSize: 12, color: MUTE }}>No {n.many} on an endpoint match.</p>}
        <p style={{ marginTop: 12, fontSize: 10.5, color: MUTE }}>Applications from an uploaded BOM have no endpoint, so they are not in the endpoint sections.</p>
      </>}
      {o.sections.includes('apps') && <>
        {appsIn(rows).map((a) => <Group key={a.id} kind={kind} rows={within(rows, { by: 'app', id: a.id }).sort(byUrgency)} limit={o.limit} where="none" title={`${a.id} ${a.name}`} sub={appLine(a)} />)}
        {!rows.length && <p style={{ fontSize: 12, color: MUTE }}>No {n.many} match.</p>}
      </>}
    </>
  );
}

function OneReport({ scope, o }: { scope: Scope; o: Opt }) {
  const isApp = scope.by === 'app';
  const has = (k: string) => o.sections.includes(k);
  const apps = isApp ? [appById(scope.id)] : appsOnEndpoint(scope.id);
  const e = endpointOf(apps[0]);
  const of = (k: ListKind) => pick(rowsOf(k), { ...o, scope });
  const sw = of('software'), cr = of('crypto'), ai = of('ai');
  const vulns = vulnRows([...sw, ...ai]);
  const part = (k: ListKind, title: string, rows: Row[]) => has(k) && <><H>{o.limit && rows.length > o.limit ? `${title}: ${o.limit} most urgent` : title}</H><Capped rows={rows} limit={o.limit}>{(rs) => <RowTable kind={k} rows={rs} where={isApp ? 'none' : 'apps'} />}</Capped></>;
  const facts: [string, string | undefined][] = isApp
    ? [['Application ID', scope.id], ['Name', apps[0].name], ['Version', apps[0].version], ['Manufacturer', apps[0].publisher], ['BOM source', e ? 'Endpoint scan' : 'Uploaded BOM'], ['Endpoint', e ? `${e.id} ${e.host}` : undefined], ['Scan path', apps[0].scanPath], ['CMDB link', apps[0].linkedCi ? [apps[0].linkedCi.id, apps[0].linkedCi.name].filter(Boolean).join(' ') : undefined], ['Last BOM', appSummary(apps[0]).lastGenerated ?? undefined]]
    : [['Endpoint ID', scope.id], ['Host name', e?.host], ['IP address', e?.ip], ['Operating system', e?.os], ['Remote office', e?.office], ['Applications scanned', num(apps.length)]];
  return (
    <>
      {has('details') && <><H>{isApp ? 'Application' : 'Endpoint'}</H>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: '8px 24px' }}>
          {facts.map(([k, v]) => (
            <div key={k}><div style={{ fontSize: 10.5, color: MUTE }}>{k}</div><div style={{ fontSize: 12 }}>{v || '—'}</div></div>
          ))}
        </div></>}
      {has('summary') && <><H>Summary</H>
        <Kpis items={[['Software', sw.length], ['Crypto assets', cr.length], ['AI components', ai.length], ['P0 + P1', urgent([...sw, ...cr, ...ai]), true], ['Vulnerable software', sw.filter((r) => r.raw.vulnerabilities).length, true], ['CVEs', uniq(vulns.map((v) => v.id)).length, true]]} />
        <Split rows={[...sw, ...cr, ...ai]} /></>}
      {!isApp && has('apps') && <><H>Applications</H>
        <Table head={['Application', 'Version', 'Scan path', 'Software', 'Crypto', 'AI', 'Last BOM']} widths={[undefined, '80px', '26%', '58px', '50px', '40px', '86px']}
          rows={apps.map((a: any) => { const n = (rs: Row[]) => rs.filter((r) => r.places.some((p) => p.app.id === a.id)).length; return [<>{a.name}<Sub>{a.id}</Sub></>, a.version, a.scanPath ?? '—', num(n(sw)), num(n(cr)), num(n(ai)), appSummary(a).lastGenerated ?? '—']; })} /></>}
      {part('software', 'Software components', sw)}
      {part('crypto', 'Crypto assets', cr)}
      {part('ai', 'AI components', ai)}
      {has('vulns') && <><H>Vulnerabilities</H>
        <Table head={['CVE', 'Component', 'Severity', 'CVSS', 'CISA KEV', 'Fix version', ...(isApp ? [] : ['Application'])]} widths={['112px', undefined, '58px', '44px', '62px', '15%', ...(isApp ? [] : ['20%'])]}
          rows={vulns.map((v) => [v.id, <>{v.row.name} {versionOf(v.row)}</>, v.sev || '—', v.cvss ?? '—', v.kev ? 'Yes' : 'No', v.fix || 'No fix yet', ...(isApp ? [] : [v.row.places.map((p) => p.app.name).join(', ')])])} /></>}
    </>
  );
}

// ── the Applications list ──
/** Applications with their components. A priority filter keeps the applications that have a matching component. */
function appsWith(o: Opt) {
  const rows = KINDS.flatMap((k) => pick(rowsOf(k), o));
  const all = o.prios.length === LEVELS.length + 1;
  return listApps().filter((a: any) => !o.scope || (o.scope.by === 'app' ? a.id : endpointOf(a)?.id) === o.scope.id)
    .map((app: any) => ({ app, bom: appSummary(app), rows: within(rows, { by: 'app', id: app.id }).sort(byUrgency) }))
    .filter((x: any) => all || x.rows.length);
}
const KINDS: ListKind[] = ['software', 'crypto', 'ai'];
const dash = (n: number) => (n ? num(n) : '—');
function AppsReport({ o }: { o: Opt }) {
  const list = appsWith(o);
  const n = (f: (x: any) => boolean) => list.filter((x: any) => f({ product: x.app, bom: x.bom })).length;
  return (
    <>
      {o.sections.includes('summary') && <><H>Summary</H>
        <Kpis items={[['Applications', list.length], ['Scanned by agent', n(appFocus.endpoint)], ['Uploaded BOMs', n(appFocus.ingested)], ['Vulnerable', n(appFocus.vulnerable), true], ['Scan failed', n(appFocus.failed), true], ['With P0 or P1', list.filter((x: any) => urgent(x.rows)).length, true]]} /></>}
      {o.sections.includes('list') && <><H>Applications</H>
        <Table head={['Application', 'BOM source', 'Software', 'Vulnerable', 'Crypto', 'AI', 'Highest priority', 'Last BOM']} widths={[undefined, '21%', '58px', '66px', '50px', '36px', '64px', '82px']}
          rows={list.map(({ app, bom, rows }: any) => { const e = endpointOf(app); return [<>{app.name}<Sub>{app.id} · {app.publisher}</Sub></>, e ? <>Endpoint scan<Sub>{e.id} {e.host}</Sub></> : 'Uploaded BOM', dash(bom.components), dash(bom.vulnerabilities), dash(bom.cryptoAssets), dash(bom.aiComponents), <Pr p={most(rows.map((r: Row) => r.prio))} />, bom.lastGenerated ?? '—']; })} />
        <p style={{ margin: '6px 0 0', fontSize: 10.5, color: MUTE }}>Counts are those on the Applications page. Highest priority here covers software, crypto and AI components; the page's Highest Priority column covers crypto only.</p></>}
      {o.sections.includes('details') && list.map(({ app, rows }: any) => {
        const of = (k: ListKind) => rows.filter((r: Row) => r.kind === k) as Row[];
        return (
          <section key={app.id}>
            <H>{app.id} {app.name}</H>
            <div style={{ marginBottom: 8, fontSize: 11, color: MUTE }}>{appLine(app)}</div>
            <Kpis items={[['Software', of('software').length], ['Crypto assets', of('crypto').length], ['AI components', of('ai').length], ['P0 + P1', urgent(rows), true], ['Vulnerable software', of('software').filter((r) => r.raw.vulnerabilities).length, true], ['CVEs', uniq(rows.flatMap(cvesOf)).length, true]]} />
            <Split rows={rows} />
            {KINDS.filter((k) => of(k).length).map((k) => <div key={k} style={{ marginTop: 10 }}><div style={{ fontSize: 11.5, fontWeight: 600, margin: '0 0 2px', breakAfter: 'avoid' }}>{CAP[k]}s</div><Capped rows={of(k)} limit={o.limit}>{(rs) => <RowTable kind={k} rows={rs} where="none" />}</Capped></div>)}
          </section>
        );
      })}
      {!list.length && <p style={{ fontSize: 12, color: MUTE }}>No applications match.</p>}
    </>
  );
}
const csvApps = (o: Opt) => saveCSV(slug(`applications-${o.scope?.id ?? ''}-list-${today()}`),
  ['Application ID', 'Application', 'Version', 'BOM source', 'Scan path', 'Endpoint ID', 'Host name', 'CI', 'Manufacturer', 'BOM status', 'Software components', 'Vulnerable components', 'Crypto assets', 'AI components', 'PQC readiness %', 'Quantum vulnerable', 'Highest crypto priority', 'Highest priority (all components)', 'Last BOM', 'Created date', 'Last updated date'],
  appsWith(o).map(({ app, bom, rows }: any) => {
    const e = endpointOf(app), q = appQbom(app.id);
    return [app.id, app.name, app.version === '—' ? '' : app.version, e ? 'Endpoint scan' : 'Uploaded BOM', app.scanPath ?? '', e?.id, e?.host, app.linkedCi?.id, app.publisher, bom.status ?? '', bom.components, bom.vulnerabilities, bom.cryptoAssets, bom.aiComponents,
      q?.readiness.pct ?? '', q?.hasCbom ? q.readiness.vulnerable : '', q?.highestUrgency ?? '', most(rows.map((r: Row) => r.prio)) ?? '', bom.lastGenerated ?? '', app.createdAt ?? app.addedOn, app.updatedAt ?? app.createdAt ?? app.addedOn];
  }));

function exportCSV(ctx: Ctx, o: Opt): number {
  if (ctx.kind === 'apps' && o.dataset === 'list') return csvApps(o);
  if (isList(ctx.kind)) {
    const by: OneKind | null = o.dataset === 'endpoints' ? 'endpoint' : o.dataset === 'apps' ? 'app' : null;
    const base = slug(`${NOUN[ctx.kind].page}-${o.scope?.id ?? ''}-${by === 'endpoint' ? 'per-endpoint' : by ? 'per-application' : 'list'}-${today()}`);
    const rows = pick(rowsOf(ctx.kind), o);
    return by ? csvByPlace(ctx.kind, rows, by, base) : csvList(ctx.kind, rows, base);
  }
  const by: OneKind = ctx.kind === 'endpoint' ? 'endpoint' : 'app';
  const of = (k: ListKind) => pick(rowsOf(k), ctx.id ? { ...o, scope: { by, id: ctx.id } } : o);
  const base = slug(`${ctx.id ?? 'applications'}-${ctx.name ?? o.scope?.id ?? ''}-${o.dataset === 'all' ? 'components' : o.dataset === 'vulns' ? 'vulnerabilities' : o.dataset}-${today()}`);
  const head = [...EP_COLS.map(([h]) => h), ...APP_COLS.map(([h]) => h)];
  if (o.dataset === 'vulns') return saveCSV(base, [...head, 'CVE ID', 'Title', 'Severity', 'CVSS', 'CISA KEV', 'Published', 'Type', 'Component ID', 'Component', 'Version', 'Fix version'],
    vulnRows([...of('software'), ...of('ai')]).flatMap((v) => v.row.places.map((p) => [...placeCols(p), v.id, v.title, v.sev, v.cvss ?? '', yes(v.kev), v.published, TYPE[v.row.kind], v.row.id, v.row.name, versionOf(v.row), v.fix])).sort(byApp));
  if (o.dataset !== 'all') return csvByPlace(o.dataset as ListKind, of(o.dataset as ListKind), by, base);
  return saveCSV(base, [...head, 'Type', 'Component ID', 'Component', 'Version / Algorithm', 'Priority', 'CVE IDs', 'Action'],
    KINDS.flatMap((k) => of(k).flatMap((r) => r.places.map((p) => [...placeCols(p), TYPE[k], r.id, r.name, versionOf(r), p.prio ?? '', cvesOf(r), actionOf(r)]))).sort(byApp));
}

// ── dialog and preview ──
type Ctx = { kind: ListKind | 'apps'; id?: undefined; name?: undefined } | { kind: OneKind; id: string; name?: string };
const btn = 'inline-flex h-8 flex-shrink-0 items-center gap-1.5 rounded border border-[#DFE5ED] bg-white px-3 text-[13px] font-medium text-[#364658] transition-colors hover:border-[#3D8BD0] hover:bg-[#F5F7FA]';
const primary = 'inline-flex h-8 flex-shrink-0 items-center gap-1.5 rounded bg-[#3D8BD0] px-4 text-[13px] font-medium text-white transition-colors hover:bg-[#2F7AB8] disabled:opacity-50';
const chip = (on: boolean) => `rounded border px-2.5 py-1 text-[12px] font-medium transition-colors ${on ? 'border-[#3D8BD0] bg-[#EBF5FF] text-[#3D8BD0]' : 'border-[#DFE5ED] bg-white text-[#364658] hover:bg-[#F5F7FA]'}`;
const subject = (c: Ctx) => (isOne(c.kind) ? `${c.id}${c.name ? ` ${c.name}` : ''}` : isList(c.kind) ? NOUN[c.kind].page : 'Applications');
const flip = <T,>(xs: T[], x: T) => (xs.includes(x) ? xs.filter((y) => y !== x) : [...xs, x]);
const useEscape = (f: () => void) => useEffect(() => {
  const k = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopImmediatePropagation(); f(); } };
  window.addEventListener('keydown', k, true);
  return () => window.removeEventListener('keydown', k, true);
}, []);

function Dialog({ ctx, onClose, onReport, onAdvanced }: { ctx: Ctx; onClose: () => void; onReport: (o: Opt) => void; onAdvanced?: () => void }) {
  const k = ctx.kind;
  const templates = templatesOf(k);
  const [mode, setMode] = useState<'template' | 'custom'>('template');
  const [tpl, setTpl] = useState(templates[0].id);
  const [o, setO] = useState<Opt>(() => fill(k, { format: 'pdf' }));
  const [where] = useState(() => { const rows = isList(k) ? rowsOf(k) : k === 'apps' ? KINDS.flatMap(rowsOf) : []; return { eps: endpointsIn(rows), apps: appsIn(rows) }; });
  useEscape(onClose);
  const opt = mode === 'template' ? fill(k, templates.find((t) => t.id === tpl)!.opt) : o;
  const ok = opt.prios.length > 0 && (opt.format === 'csv' || opt.sections.length > 0);
  const go = () => {
    if (opt.format === 'pdf') { onReport(opt); return; }
    try {
      const n = exportCSV(ctx, opt);
      toast.success(`CSV saved · ${num(n)} row${n === 1 ? '' : 's'}`);
      onClose();
    } catch (e: any) { toast.error(`Could not prepare the download: ${e?.message ?? e}`); }
  };
  const label = 'pt-1 text-[13px] text-[#7B8FA5]';
  return createPortal(
    <div className="fixed inset-0 flex items-center justify-center bg-black/50 p-4" style={{ zIndex: 10003 }} onClick={(e) => { e.stopPropagation(); onClose(); }}>
      <div role="dialog" aria-modal="true" aria-label={`Download · ${subject(ctx)}`} className="flex max-w-full flex-col rounded-lg bg-white shadow-xl" style={{ width: 600, maxHeight: '92vh' }} onClick={(e) => e.stopPropagation()}>
        <div className="flex items-start justify-between gap-3 border-b border-[#DFE5ED] px-5 py-3">
          <div className="min-w-0">
            <h3 className="truncate text-[16px] font-semibold text-[#364658]">Download · {subject(ctx)}</h3>
            <p className="mt-0.5 text-[12px] text-[#7B8FA5]">{k === 'app' ? 'Covers the latest BOMs of this application.' : k === 'endpoint' ? 'Covers every application scanned on this endpoint.' : 'Covers the whole list, not only what is filtered on the page.'}</p>
          </div>
          <button type="button" aria-label="Close" onClick={onClose} className="flex size-8 flex-shrink-0 items-center justify-center rounded text-[#7B8FA5] transition-colors hover:bg-[#F3F4F6]"><X size={16} /></button>
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto px-5 py-4">
          <div className="mb-3 flex gap-2">
            {(['template', 'custom'] as const).map((m) => <button key={m} type="button" aria-pressed={mode === m} className={chip(mode === m)} onClick={() => setMode(m)}>{m === 'template' ? 'Ready-made reports' : 'Custom'}</button>)}
          </div>
          {mode === 'template' ? (
            <div className="space-y-2">
              {templates.map((t) => (
                <button key={t.id} type="button" aria-pressed={tpl === t.id} onClick={() => setTpl(t.id)} className={`flex w-full items-start gap-3 rounded border px-3 py-2.5 text-left transition-colors ${tpl === t.id ? 'border-[#3D8BD0] bg-[#F5FAFF]' : 'border-[#DFE5ED] bg-white hover:bg-[#F9FAFB]'}`}>
                  <span className={`mt-0.5 flex-shrink-0 ${tpl === t.id ? 'text-[#3D8BD0]' : 'text-[#9CA3AF]'}`}>{t.opt.format === 'pdf' ? <FileText size={16} /> : <Table2 size={16} />}</span>
                  <span className="min-w-0 flex-1">
                    <span className="flex items-center gap-2 text-[13px] font-semibold text-[#364658]">{t.label}<span className="rounded-sm bg-[#F1F5F9] px-1.5 py-0.5 text-[11px] font-medium text-[#475467]">{t.opt.format.toUpperCase()}</span></span>
                    <span className="mt-0.5 block text-[12px] text-[#7B8FA5]">{t.sub}</span>
                  </span>
                </button>
              ))}
            </div>
          ) : (
            <div className="grid items-start gap-3 text-[13px] text-[#364658]" style={{ gridTemplateColumns: '84px minmax(0, 1fr)' }}>
              <span className={label}>Format</span>
              <div className="flex gap-2">{(['pdf', 'csv'] as const).map((f) => <button key={f} type="button" aria-pressed={o.format === f} className={chip(o.format === f)} onClick={() => setO({ ...o, format: f })}>{f.toUpperCase()}</button>)}</div>
              {o.format === 'pdf' ? <>
                <span className={label}>Sections</span>
                <div className="flex flex-wrap gap-2">{sectionsOf(k).map(([v, l]) => <button key={v} type="button" aria-pressed={o.sections.includes(v)} className={chip(o.sections.includes(v))} onClick={() => setO({ ...o, sections: flip(o.sections, v) })}>{l}</button>)}</div>
              </> : <>
                <span className={label}>Data</span>
                <div className="flex flex-wrap gap-2">{datasetsOf(k).map(([v, l]) => <button key={v} type="button" aria-pressed={o.dataset === v} className={chip(o.dataset === v)} onClick={() => setO({ ...o, dataset: v })}>{l}</button>)}</div>
              </>}
              {!isOne(k) && <>
                <span className={label}>Where</span>
                <select aria-label="Where" value={o.scope ? `${o.scope.by}:${o.scope.id}` : ''} onChange={(e) => { const [by, id] = e.target.value.split(':'); setO({ ...o, scope: id ? { by: by as OneKind, id } : null }); }} className="app-select h-9 w-full rounded border border-[#d1d5db] bg-white px-3 text-[13px] text-[#364658] focus:border-[#3D8BD0] focus:outline-none">
                  <option value="">All endpoints and applications</option>
                  <optgroup label="Endpoints">{where.eps.map((e) => <option key={e.id} value={`endpoint:${e.id}`}>{e.id} · {e.host}</option>)}</optgroup>
                  <optgroup label="Applications">{where.apps.map((a) => <option key={a.id} value={`app:${a.id}`}>{a.id} · {a.name}</option>)}</optgroup>
                </select>
              </>}
              <span className={label}>Priority</span>
              <div className="flex flex-wrap gap-2">{[...LEVELS, NONE].map((p) => <button key={p} type="button" aria-pressed={o.prios.includes(p)} className={chip(o.prios.includes(p))} onClick={() => setO({ ...o, prios: flip(o.prios, p) })}>{p === NONE ? 'No priority' : p}</button>)}</div>
              {onAdvanced && <><span /><button type="button" onClick={onAdvanced} className="text-left text-[13px] font-medium text-[#3D8BD0] hover:underline">Choose columns and grouping instead</button></>}
            </div>
          )}
        </div>
        <div className="flex items-center justify-between gap-3 border-t border-[#DFE5ED] px-5 py-3">
          <span className="text-[12px] text-[#7B8FA5]">{opt.format === 'pdf' ? 'Opens a preview. Choose Save as PDF there.' : 'Saves a CSV file that opens in Excel.'}</span>
          <div className="flex gap-2">
            <button type="button" className={btn} onClick={onClose}>Cancel</button>
            <button type="button" className={primary} onClick={go} disabled={!ok}><Download size={14} />{opt.format === 'pdf' ? 'Open report' : 'Download CSV'}</button>
          </div>
        </div>
      </div>
    </div>, document.body);
}

// The page's white is set here, not inline: the dark theme repaints any inline white background, in print too.
const PRINT = '#bom-print .bom-sheet{background:#fff}@media print{@page{size:A4;margin:12mm}html,body{height:auto!important;overflow:visible!important;background:#fff!important}body>*:not(#bom-print){display:none!important}#bom-print{position:static!important;overflow:visible!important;background:#fff!important}#bom-print .bom-noprint{display:none!important}#bom-print .bom-sheet{width:auto!important;margin:0!important;padding:0!important;box-shadow:none!important}#bom-print *{-webkit-print-color-adjust:exact;print-color-adjust:exact}}';

function Preview({ ctx, o, onClose }: { ctx: Ctx; o: Opt; onClose: () => void }) {
  useEscape(onClose);
  const name = slug(`${isOne(ctx.kind) ? `${subject(ctx)}-` : ''}${o.title}-${o.scope?.id ?? ''}-${today()}`);
  const [at] = useState(stamp);
  const print = () => {
    const title = document.title;
    document.title = name; // the browser names the PDF after the page title
    window.addEventListener('afterprint', () => { document.title = title; }, { once: true });
    window.print();
  };
  const crypto = ctx.kind === 'crypto' || (ctx.kind === 'apps' && o.sections.includes('details')) || (isOne(ctx.kind) && ['summary', 'crypto', 'apps'].some((x) => o.sections.includes(x)));
  const all = o.prios.length === LEVELS.length + 1;
  const filters = [all ? '' : `priority ${o.prios.map((p) => (p === NONE ? 'none' : p)).sort().join(', ')}`, o.scope ? `${o.scope.by === 'app' ? 'application' : 'endpoint'} ${o.scope.id}` : ''].filter(Boolean);
  return createPortal(
    <div id="bom-print" role="dialog" aria-modal="true" aria-label="Report preview" className="fixed inset-0 overflow-y-auto" style={{ zIndex: 10004, background: '#E4E7EC' }} onClick={(e) => e.stopPropagation()}>
      <style>{PRINT}</style>
      <div className="bom-noprint sticky top-0 z-10 flex items-center justify-between gap-3 border-b border-[#DFE5ED] bg-white px-5 py-2.5">
        <span className="min-w-0 truncate text-[13px] font-medium text-[#364658]">Report preview <span className="font-normal text-[#7B8FA5]">· {name}.pdf</span></span>
        <div className="flex gap-2">
          <button type="button" className={btn} onClick={onClose}><X size={14} />Close</button>
          <button type="button" className={primary} onClick={print}><Printer size={14} />Print / Save as PDF</button>
        </div>
      </div>
      <div className="bom-sheet" style={{ width: 860, maxWidth: '100%', margin: '24px auto', padding: '32px 40px', color: INK, boxShadow: '0 4px 12px rgba(0,0,0,.12)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', gap: 16, borderBottom: '2px solid #3D8BD0', paddingBottom: 8 }}>
          <div>
            <div style={{ fontSize: 10.5, color: MUTE }}>Motadata ServiceOps · BOM</div>
            <div style={{ fontSize: 19, fontWeight: 600 }}>{o.title}</div>
            <div style={{ fontSize: 12, color: '#475467' }}>{subject(ctx)}</div>
            {filters.length > 0 && <div style={{ fontSize: 10.5, color: MUTE }}>Filtered: {filters.join(' · ')}</div>}
          </div>
          <div style={{ fontSize: 10.5, color: MUTE, textAlign: 'right', whiteSpace: 'nowrap' }}>Generated {at}</div>
        </div>
        {isOne(ctx.kind) ? <OneReport scope={{ by: ctx.kind, id: ctx.id! }} o={o} /> : isList(ctx.kind) ? <ListReport kind={ctx.kind} o={o} /> : <AppsReport o={o} />}
        <div style={{ marginTop: 24, borderTop: `1px solid ${LINE}`, paddingTop: 8, fontSize: 10, color: '#98A2B3' }}>P0 is the most urgent. A component with no priority has nothing to act on now.{crypto && ' Crypto assets are counted as on the Crypto Assets page: algorithms a file turns off, and items found only in test or documentation files, are left out.'}</div>
      </div>
    </div>, document.body);
}

/** The button. `id` is the endpoint or application for those two kinds; `onAdvanced` opens the page's own column report. */
export function BomDownloadButton({ kind, id, onAdvanced }: { kind: Kind; id?: string; onAdvanced?: () => void }) {
  const [open, setOpen] = useState(false);
  const [report, setReport] = useState<Opt | null>(null);
  const name = kind === 'app' ? appById(id!)?.name : kind === 'endpoint' ? appsOnEndpoint(id!)[0]?.agent?.hostName : undefined;
  const ctx: Ctx = isOne(kind) ? { kind, id: id!, name } : { kind };
  return <>
    <button type="button" className={btn} title="Download a report or CSV" onClick={() => setOpen(true)}><Download size={14} />Download</button>
    {open && <Dialog ctx={ctx} onClose={() => setOpen(false)} onReport={(o) => { setOpen(false); setReport(o); }} onAdvanced={onAdvanced && (() => { setOpen(false); onAdvanced(); })} />}
    {report && <Preview ctx={ctx} o={report} onClose={() => setReport(null)} />}
  </>;
}
