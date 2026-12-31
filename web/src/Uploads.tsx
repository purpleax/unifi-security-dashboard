import { ago, bytes, countryName, countryOf, dateTime, num, params, useData, type Filters, type Show } from './lib';
import { Bars, Card, Remote, State, Table, TimeChart } from './ui';

const mostlySending = (r: any) => r.up >= 10_000_000 && r.up > 3 * r.down;
const lasted = (ms: number) => ms < 60_000 ? `${Math.max(1, Math.round(ms / 1000))} s` : ms < 3_600_000 ? `${Math.round(ms / 60_000)} min` : `${(ms / 3_600_000).toFixed(1)} h`;

export function Uploads({ filters, show, open }: { filters: Filters; show: Show; open: (device: string) => void }) {
  const state = useData('/api/uploads', params(filters));
  const device = (r: any, id: string) => id === 'gateway' ? <>{r.name}<small>device not known</small></> : <button className="link" onClick={(e) => { e.stopPropagation(); open(id); }}>{r.name}</button>;
  return <State state={state}>{(d) => {
    const top = d.devices[0], share = top && d.totals.up ? Math.round(top.up / d.totals.up * 100) : 0;
    const heavy = d.pairs.filter(mostlySending);
    return <>
      {(d.unknown > 0 || d.since < d.complete) && <p className="notice wide">Upload figures are complete from {dateTime(d.complete)}. Before that they cover only some connections, so earlier totals are too low.</p>}
      <div className="tiles">
        <div><span>Sent to the internet</span><b>{bytes(d.totals.up)}</b><small>{bytes(d.totals.down)} received</small></div>
        <div><span>Sent the most</span><b className="fit">{top?.name ?? '–'}</b><small>{top ? `${bytes(top.up)}, ${share}% of the total` : ''}</small></div>
        <div><span>Mostly sending</span><b>{num(heavy.length)}</b><small>places sent 10 MB or more, and 3 times what came back</small></div>
        <div><span>Asked for from outside</span><b>{bytes(d.totals.asked)}</b><small>sent in reply to incoming connections</small></div>
      </div>
      <Card wide title="Sent over time" note="A connection is counted when it ends, so a long upload appears all at once."><TimeChart wide format={bytes} rows={d.series} step={d.step} from={d.since} series={[{ key: 'up', label: 'Sent', color: 'var(--series)' }]} /></Card>
      <Card title="Devices that sent the most" note="Choose one to see its profile."><Bars format={bytes} empty="Nothing sent in this period." onPick={(id) => id !== 'gateway' ? open(id) : show({ device: id, action: 'allowed', kind: 'incoming' })}
        rows={d.devices.slice(0, 12).map((r: any) => ({ id: r.id, label: r.name, value: r.up, sub: `${num(r.dests)} ${r.dests === 1 ? 'destination' : 'destinations'}` }))} /></Card>
      <Card title="Where it went" note="Choose one to see its connections."><Bars format={bytes} empty="Nothing sent in this period." onPick={(q) => show({ q, action: 'allowed' })}
        rows={d.destinations.map((r: any) => ({ id: r.dest, label: r.dest, value: r.up, sub: [r.owner, countryOf(r)].filter(Boolean).join(' · ') }))} /></Card>
      <Card wide title="Who sent what where" note="Choose a row to see its connections."><Table empty="Nothing sent in this period." onRow={(r) => show({ device: r.device, q: r.dest, action: 'allowed' })} rows={d.pairs.map((r: any) => ({ ...r, id: `${r.device} ${r.dest}` }))} columns={[
        { label: 'Device', cell: (r) => device(r, r.device) }, { label: 'Destination', cell: (r) => <>{r.dest}{r.owner && ` · ${r.owner}`}{mostlySending(r) && <span className="tag new">Mostly sending</span>}{r.asked ? <span className="tag new">Asked from outside</span> : null}</> }, { label: 'Country', cell: countryOf },
        { label: 'Sent', right: true, cell: (r) => <b>{bytes(r.up)}</b> }, { label: 'Received', right: true, cell: (r) => bytes(r.down) }, { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }]} /></Card>
      <Card wide title="Largest single uploads" note="Connections that sent 1 MB or more."><Table empty="None in this period." rows={d.largest} onRow={(r) => show({ device: r.device, q: r.ip, action: 'allowed', at: String(r.time + 1) })} columns={[
        { label: 'Ended', cell: (r) => dateTime(r.time) }, { label: 'Device', cell: (r) => device(r, r.device) }, { label: '', cell: (r) => r.direction === 'incoming' ? '←' : '→' }, { label: 'Other end', cell: (r) => <Remote ip={r.ip} domain={r.domain} inferred={r.inferred} owner={r.owner} listed={r.listed} /> },
        { label: 'Country', cell: (r) => countryName(r.country) }, { label: 'Service', cell: (r) => <>{r.app ?? ''}<small>{r.protocol}{r.port ? `/${r.port}` : ''}</small></> }, { label: 'Lasted', right: true, cell: (r) => lasted(r.duration) }, { label: 'Sent', right: true, cell: (r) => <b>{bytes(r.up)}</b> }]} /></Card>
    </>;
  }}</State>;
}
