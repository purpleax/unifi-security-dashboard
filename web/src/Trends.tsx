import { ago, countryName, dateTime, num, params, useData, type Filters, type LogView, type Show } from './lib';
import { Card, Remote, State, Table, TimeChart } from './ui';

// The next period up, which always covers the one before as well.
const WIDER: Record<string, string> = { '1h': '24h', '24h': '7d', '7d': '14d', '14d': '30d', '30d': '1y', '1y': '1y' };
const DAY = 86_400_000;
const day = (t: number) => new Date(t).toLocaleDateString([], { day: 'numeric', month: 'short' });
const change = (now: number, before: number) => !before ? 'none before' : now === before ? 'no change' : `${now > before ? '▲' : '▼'} ${num(Math.round(Math.abs(now - before) / before * 100))}%, was ${num(before)}`;
// Splits "Telnet (23)" so the number doesn't get cut off in a narrow box.
const name = (c: any) => c.label.replace(/ \(\d+\)$/, '');
const port = (c: any) => { const p = / \((\d+)\)$/.exec(c.label)?.[1]; return p ? `port ${p} · ` : ''; };
// Small wobbles aren't marked, so an arrow means something.
const arrow = (r: any) => Math.abs(r.now - r.before) < 10 || Math.abs(r.now - r.before) < r.before / 4 ? '' : r.now > r.before ? ' ▲' : ' ▼';

export function Trends({ filters, show }: { filters: Filters; show: Show }) {
  const state = useData('/api/trends', params(filters), 60_000);
  const attempts = (attempt: string, more: LogView & { range?: string } = {}) => show({ attempt, ...more });
  // Something that has stopped has nothing to show in this period, so look further back.
  const pick = (attempt: string, r: any) => attempts(attempt, r.now ? {} : { range: WIDER[filters.range]! });
  return <State state={state}>{(d) => {
    const label = (r: any) => d.unit === 'day' ? day(r.t) : d.unit === 'week' ? `Week from ${day(r.t)}` : dateTime(r.t);
    const when = (f: any) => d.unit === 'day' ? `on ${day(f.t)}` : d.unit === 'week' ? `in the week from ${day(f.t)}` : `in the hour from ${dateTime(f.t)}`;
    const moved = (what: string, f: any) => f.before && f.now ? `${what} ${f.now > f.before ? 'rose' : 'fell'} from ${num(f.before)} to ${num(f.now)}` : f.now ? `${what} are new: ${num(f.now)}, and none in the period before` : `${what} stopped: ${num(f.before)} in the period before, and none now`;
    const sentence = (f: any): [string, () => void] =>
      f.type === 'port' ? [moved(`Attempts aimed at ${f.label}`, f), () => pick(`port:${f.key}`, f)]
        : f.type === 'country' ? [moved(`Attempts from ${countryName(f.key)}`, f), () => pick(`country:${f.key}`, f)]
          : f.type === 'sweep' ? [`One address tried ${num(f.ports)} different ports on ${day(f.t)}`, () => attempts(`ip:${f.ip}`, { from: String(f.t), at: String(f.end) })]
            : [`The busiest time was ${when(f).replace(/^(on|in) /, '')}, with ${num(f.attempts)} attempts. ${num(f.usual)} is typical`, () => attempts('all', { from: String(f.t), at: String(f.end) })];
    const versus = (now: number, before: number) => d.comparable ? change(now, before) : 'nothing to compare yet';
    const columns = (title: string, name: (r: any) => string) => [{ label: title, cell: name }, { label: 'Now', right: true, cell: (r: any) => num(r.now) + (d.comparable ? arrow(r) : '') }, ...(d.comparable ? [{ label: 'Before', right: true, cell: (r: any) => num(r.before) }] : [])];
    const rows = (list: any[]) => list.map((r) => ({ ...r, id: r.key }));
    return <>
      <p className="notice">{d.rule && /region/i.test(d.rule.name) && d.rule.share >= .5 ? `Your gateway's ${d.rule.name} rule stopped ${d.rule.share >= .95 ? 'almost all' : `${Math.round(d.rule.share * 100)}%`} of these attempts, so this page mostly shows countries you block. Attempts from elsewhere may not be recorded.` : 'Only attempts that the gateway blocked and recorded are counted here.'}
        {d.comparable ? ` Compared with ${dateTime(d.earlier)} to ${dateTime(d.since)}.` : d.first ? ` There is no full period before this one to compare with: the history starts on ${day(d.first)}.` : ''}</p>
      <div className="tiles">
        <div><span>Blocked attempts</span><b>{num(d.total.now)}</b><small>{versus(d.total.now, d.total.before)}</small></div>
        <div><span>Addresses trying</span><b>{num(d.addresses.now)}</b><small>{versus(d.addresses.now, d.addresses.before)}</small></div>
        <div><span>Most wanted</span><b className="fit">{d.wanted ? name(d.wanted) : '–'}</b><small>{d.wanted ? `${port(d.wanted)}${num(d.wanted.now)} attempts` : ''}</small></div>
        <div><span>Growing fastest</span><b className="fit">{d.growing ? name(d.growing) : '–'}</b><small>{d.growing ? `${port(d.growing)}${num(d.growing.now)} attempts, was ${num(d.growing.before)}` : d.comparable ? 'nothing has grown much' : 'nothing to compare yet'}</small></div>
      </div>
      <Card wide title="What stood out" note={d.facts.length ? 'Choose any item on this page to see its connections.' : 'Nothing unusual in this period.'}>
        {d.facts.length > 0 && <ul className="facts">{d.facts.map((f: any, i: number) => { const [text, go] = sentence(f); return <li key={i}><button className="link" onClick={go}>{text}</button></li>; })}</ul>}
      </Card>
      <Card wide title={`Blocked attempts by ${d.unit === 'minutes' ? 'time' : d.unit}`} note={`${d.sharing.now ? `${num(d.sharing.now)} more look like other people's file-sharing apps rather than attacks. They are shown in grey and left out of every other number here. ` : ''}The first and last columns may be part-filled.`}>
        <TimeChart wide rows={d.series} label={label} step={d.unit === 'day' || d.unit === 'week' ? DAY : 3_600_000} from={d.since} onPick={(r) => attempts('both', { from: String(r.t), at: String(r.end) })}
          series={[{ key: 'attempts', label: 'Attempts to get in', color: 'var(--series)' }, { key: 'sharing', label: 'Likely file sharing', color: 'var(--muted)' }]} /></Card>
      <Card title="What they tried"><Table empty="No blocked attempts from outside." rows={rows(d.ports)} onRow={(r) => pick(`port:${r.key}`, r)} columns={columns('Target', (r) => r.label)} /></Card>
      <Card title="Where from"><Table empty="No blocked attempts from outside." rows={rows(d.countries)} onRow={(r) => pick(`country:${r.key}`, r)} columns={columns('Country', (r) => countryName(r.key))} /></Card>
      <Card wide title="Keeps coming back" note={`Addresses that tried on three or more days, out of the ${filters.range === '1y' ? 'last year' : 'last 30 days'}.`}><Table empty="No address has come back on three or more days." rows={d.returning.map((r: any) => ({ ...r, id: r.ip }))} onRow={(r) => attempts(`ip:${r.ip}`, { range: filters.range === '1y' ? '1y' : '30d' })} columns={[
        { label: 'Address', cell: (r) => <Remote ip={r.ip} owner={r.owner} /> }, { label: 'Country', cell: (r) => countryName(r.country) }, { label: 'Days seen', right: true, cell: (r) => `${r.days} of ${d.days}` },
        { label: 'Attempts', right: true, cell: (r) => num(r.attempts) }, { label: 'Ports', right: true, cell: (r) => num(r.ports) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }]} /></Card>
    </>;
  }}</State>;
}
