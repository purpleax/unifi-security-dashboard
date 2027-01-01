import { useEffect, useState } from 'react';
import { ago, bytes, clock, countryName, dateTime, num, params, post, useData, type Filters, type LogView, type Show } from './lib';
import { Inbound } from './Inbound';
import { Action, Bars, Card, Remote, State, Table, TimeChart, TimelineButton } from './ui';

export function Overview({ filters, status, dismiss, expected, open, show }: { show: Show; filters: Filters; status: any; dismiss: (id?: string) => void; expected: (alert: any) => void; open: (device: string) => void }) {
  const state = useData('/api/overview', params(filters));
  const wan = status?.wan;
  // Named after the rule that matched. Blocked ones cover every attempt, allowed ones a single hour.
  const showThreat = (a: any) => show({ device: a.device ?? '', range: Date.now() - a.time < 29 * 86_400_000 ? '30d' : '1y', action: a.title.startsWith('Blocked') ? 'blocked' : 'allowed', q: a.title.slice(a.title.indexOf(': ') + 2), ...(a.title.startsWith('Blocked') ? {} : { at: String((Math.floor(a.time / 3_600_000) + 1) * 3_600_000) }) });
  const internet = !wan ? 'Checking…' : wan.status === 'ok' ? 'Online' : wan.status === 'unreachable' ? 'Gateway not answering' : 'Problem';
  return <State state={state}>{(d) => <>
    <div className="tiles">
      <div><span>Internet</span><b className={wan?.status === 'ok' ? 'good' : wan ? 'bad' : ''}>{wan?.status === 'ok' ? '✓ ' : wan ? '! ' : ''}{internet}</b><small>{wan?.latency != null ? `${Math.round(wan.latency)} ms latency` : ''}{wan?.isp ? ` · ${wan.isp}` : ''}</small></div>
      <div><span>Outside connections</span><b>{num(d.totals.connections)}</b><small>from {num(d.totals.devices)} devices</small></div>
      <div><span>Destinations</span><b>{num(d.totals.destinations)}</b><small>in {num(d.totals.countries)} countries</small></div>
      <div><span>Blocked</span><b>{num(d.totals.blocked)}</b><small>in both directions</small></div>
    </div>
    <Card wide title="Alerts" note={status?.alerts.length ? undefined : 'Nothing needs your attention.'}>
      {status?.alerts.length > 0 && <><ul className="alerts">{status.alerts.slice(0, 12).map((a: any) => <li key={a.id}><span className={`mark ${a.severity}`} aria-label={a.severity}>{a.severity === 'good' ? '✓' : '!'}</span>
        <div><b>{a.title}</b><small>{a.detail}</small></div><time title={dateTime(a.time)}>{ago(a.time)}</time><span className="buttons"><TimelineButton event={{ alert: a.id }} />{a.kind === 'threat' && <button onClick={() => showThreat(a)}>Show connections</button>}{a.kind === 'listed' && <button onClick={() => show({ device: a.device, range: '30d', listed: a.id.slice(a.id.lastIndexOf(':') + 1) })}>Show connections</button>}{a.kind === 'checkin' && <button onClick={() => show({ device: a.device, range: '7d', q: JSON.parse(a.signals)[0].key.slice(8) })}>Show connections</button>}{a.kind === 'scan' && <button onClick={() => show({ device: a.device, range: '7d', scan: JSON.parse(a.signals)[0].key.slice(5) })}>Show connections</button>}{a.device && a.device !== 'gateway' && <button onClick={() => open(a.device)}>Profile</button>}{a.kind === 'scan' && <><button title="Stop alerting on this for this device" onClick={() => expected(a)}>Expected</button></>}<button onClick={() => dismiss(a.id)}>Dismiss</button></span></li>)}</ul>
        <p className="foot">{status.alerts.length > 12 && `Showing 12 of ${status.alerts.length === 100 ? 'at least 100' : status.alerts.length}. `}<button onClick={() => dismiss()}>Dismiss all</button></p></>}
    </Card>
    <Card title="Connections over time"><TimeChart rows={d.series} step={d.step} from={d.since} series={[{ key: 'allowed', label: 'Allowed, outbound', color: 'var(--series)' }, { key: 'blocked', label: 'Blocked', color: 'var(--bad)' }]} /></Card>
    <Card title="Internet latency" note="Average milliseconds, recorded while this dashboard runs."><TimeChart line unit=" ms" rows={d.latency} step={d.step} from={d.since} series={[{ key: 'ms', label: 'Latency', color: 'var(--series)' }]} /></Card>
  </>}</State>;
}

export function Devices({ filters, open }: { filters: Filters; open: (id: string) => void }) {
  const state = useData('/api/devices', params(filters));
  return <State state={state}>{(d) => <Card wide title="Devices" note={`${d.rows.filter((r: any) => r.online).length} online. Choose one to see what is normal for it.`}>
    <Table empty="No devices yet." rows={d.rows} onRow={(r) => open(r.id)} columns={[
      { label: 'Device', cell: (r) => <><b>{r.name}</b>{Date.now() - r.first_seen < 7 * 86_400_000 && <span className="tag new">New this week</span>}<small>{r.vendor}</small></> },
      { label: 'Status', cell: (r) => r.online ? <span className="tag ok">● Online</span> : <span className="tag">Offline</span> },
      { label: 'IP', cell: (r) => <code>{r.ip}</code> }, { label: 'Network', cell: (r) => r.network },
      { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Destinations', right: true, cell: (r) => num(r.dests) }, { label: 'Countries', right: true, cell: (r) => num(r.countries) },
      { label: 'Data', right: true, cell: (r) => bytes(r.bytes) }, { label: 'Uploaded', right: true, cell: (r) => r.up == null ? '–' : bytes(r.up) }, { label: 'First seen', right: true, cell: (r) => ago(r.first_seen) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last_seen) }]} /></Card>}</State>;
}

export function Security({ filters, open, show }: { show: Show; filters: Filters; open: (device: string) => void }) {
  const [tick, setTick] = useState(0);
  const state = useData('/api/security', { ...params(filters), v: String(tick) });
  const mark = async (path: string, device: string) => { await post(path, { device, key: 'peers' }); setTick((t) => t + 1); };
  const bars = (rows: any[], sub?: (r: any) => string | undefined) => rows.map((r) => ({ label: r.label, value: r.flows, sub: sub?.(r), id: r.id ?? r.label }));
  const blocked = { action: 'blocked' };
  return <><Inbound filters={filters} open={open} /><State state={state}>{(d) => <>
    <Card title="What blocked it" note="Rules and reputation lists that stopped traffic. Choose any item on this page to see its connections."><Bars onPick={(q) => show({ ...blocked, ...(q !== 'Unnamed rule' && { q }) })} tone="bad" empty="Nothing blocked in this period." rows={bars(d.policies)} /></Card>
    <Card title="Blocked from outside" note="Addresses that tried to get in."><Bars onPick={(q) => show({ ...blocked, kind: 'incoming', q })} tone="bad" empty="No blocked attempts from outside." rows={bars(d.sources, (r) => [r.owner, countryName(r.country)].filter(Boolean).join(' · '))} /></Card>
    <Card title="What they tried to reach"><Bars onPick={(device) => show({ ...blocked, kind: 'incoming', device })} tone="bad" empty="No blocked attempts from outside." rows={bars(d.targets, (r) => r.ports ? `ports ${r.ports.split(',').slice(0, 5).join(', ')}${r.ports.split(',').length > 5 ? '…' : ''}` : undefined)} /></Card>
    <Card title="Your devices, blocked going out" note="Worth a look: one of your devices tried something the gateway stopped. Choose a device to see what."><Bars onPick={(device) => show({ ...blocked, kind: 'outgoing', device })} tone="bad" empty="None of your devices were blocked." rows={bars(d.outbound, (r) => r.policies?.replaceAll(',', ', '))} /></Card>
    <Card wide title="Scans from outside" note="Addresses that tried five or more different ports, looking for a way in. All of these attempts were blocked, and they happen to every internet connection, so they don't raise an alert."><Table empty="No scans from outside in this period." rows={d.scans.map((r: any) => ({ ...r, id: r.ip }))} onRow={(r) => show({ ...blocked, kind: 'incoming', q: r.ip })} columns={[
      { label: 'Address', cell: (r) => <Remote ip={r.ip} owner={r.owner} listed={r.listed} /> }, { label: 'Country', cell: (r) => countryName(r.country) }, { label: 'Ports tried', right: true, cell: (r) => num(r.tried) }, { label: 'Including', cell: (r) => r.ports },
      { label: 'Attempts', right: true, cell: (r) => num(r.flows) }, { label: 'First seen', right: true, cell: (r) => ago(r.first) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }, { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ ip: r.ip, at: String(r.last) }} /></span> }]} /></Card>
    <Card wide title="Swapping data with many strangers" note="Devices that connected directly to ten or more unnamed addresses, on five or more networks, within a day. File sharing and some streaming apps do this, and so does some malware."><Table empty="None of your devices did this in this period." rows={d.peers.map((r: any) => ({ ...r, id: r.device }))} columns={[
      { label: 'Device', cell: (r) => <button className="link" onClick={() => open(r.device)}>{r.name}</button> }, { label: 'Addresses', right: true, cell: (r) => num(r.addresses) }, { label: 'Countries', right: true, cell: (r) => num(r.countries) },
      { label: 'Days', right: true, cell: (r) => num(r.days) }, { label: 'Most in a day', right: true, cell: (r) => num(r.busiest) }, { label: 'Sent', right: true, cell: (r) => r.sent == null ? '–' : bytes(r.sent) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) },
      { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ device: r.device, at: String(r.last) }} /><button onClick={() => show({ device: r.device, peers: '1', ...(filters.range === '1h' && { range: '24h' }) })}>Show connections</button>
        {r.expected ? <button aria-pressed="true" title="Click to stop treating this as expected" onClick={() => mark('/api/unexpect', r.device)}>Expected</button> : <button title="You know what this is" onClick={() => mark('/api/expect', r.device)}>Mark expected</button>}</span> }]} /></Card>
    <Card wide title="On a threat list" note="Outside addresses and names on public lists. Spamhaus DROP and HaGeZi raise an alert when one of your devices gets through to them. IPsum is only a label. Choose a row to see its connections."><Table empty="Nothing in this period was on a list." rows={d.listed} onRow={(r) => show({ action: r.blocked ? 'blocked' : 'allowed', kind: r.incoming ? 'incoming' : 'outgoing', q: r.ip })} columns={[
      { label: 'Address', cell: (r) => <Remote ip={r.ip} domain={r.domain} inferred={r.inferred} owner={r.owner} listed={r.listed} /> }, { label: 'Direction', cell: (r) => r.incoming ? '← from' : '→ to' }, { label: 'Device', cell: (r) => r.devices.replaceAll(',', ', ') },
      { label: 'Country', cell: (r) => countryName(r.country) }, { label: 'Times', right: true, cell: (r) => num(r.flows) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }, { label: 'Result', cell: (r) => <Action value={r.blocked ? 'blocked' : 'allowed'} /> }, { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ ip: r.ip, at: String(r.last) }} /></span> }]} /></Card>
    <Card wide title="Threats" note="Intrusion prevention matches and anything the gateway rated medium or high risk."><Table empty="No threats in this period." rows={d.threats} onRow={(r) => show({ device: r.device, action: r.action === 'blocked' ? 'blocked' : 'allowed', q: r.ip, at: String(r.time + 1) })} columns={[
      { label: 'Time', cell: (r) => dateTime(r.time) }, { label: 'Device', cell: (r) => r.name }, { label: 'Direction', cell: (r) => r.direction === 'incoming' ? '← from' : '→ to' },
      { label: 'Address', cell: (r) => <Remote ip={r.ip} domain={r.domain} owner={r.owner} listed={r.listed} /> }, { label: 'Country', cell: (r) => countryName(r.country) }, { label: 'Reason', cell: (r) => <>{r.policy}<small>{r.threat}</small></> },
      { label: 'Risk', cell: (r) => r.risk }, { label: 'Result', cell: (r) => <Action value={r.action} /> }, { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ flow: r.id }} /></span> }]} /></Card>
  </>}</State></>;
}

const KINDS = [['all', 'All traffic'], ['external', 'To the internet'], ['incoming', 'From the internet'], ['outgoing', 'Started by your devices'], ['local', 'Device to device'], ['gateway', 'To the gateway'], ['multicast', 'Broadcast']];
const attemptText = (view: string) => {
  const [, kind, value = ''] = /^(\w+):(.*)$/.exec(view) ?? [];
  const [protocol, port] = value.split('/');
  return view === 'both' ? 'blocked attempts from outside, including likely file sharing' : `blocked attempts from outside${kind === 'port' ? port ? ` on ${protocol} port ${port}` : ` with no port${protocol ? ` (${protocol})` : ''}` : kind === 'country' ? ` from ${countryName(value)}` : kind ? ` from ${value}` : ''}, without likely file sharing`;
};
export function Log({ filters, view, clear }: { filters: Filters; view: LogView; clear: () => void }) {
  const [text, setText] = useState(view.q ?? ''), [q, setQ] = useState(view.q ?? ''), [kind, setKind] = useState(view.kind ?? 'all'), [action, setAction] = useState(view.action ?? 'all'), [before, setBefore] = useState<number[]>([]);
  useEffect(() => { const t = setTimeout(() => setQ(text), 300); return () => clearTimeout(t); }, [text]);
  useEffect(() => setBefore([]), [q, kind, action, filters.range, filters.device]);
  const state = useData('/api/flows', { ...params(filters), kind, action, ...(q && { q }), ...(view.dns && { dns: view.dns }), ...(view.listed && { listed: view.listed }), ...(view.scan && { scan: view.scan }), ...(view.peers && { peers: '1' }), ...(view.attempt && { attempt: view.attempt }), ...(view.from && { from: view.from }), ...(view.place && { place: view.place }), ...((before.length || view.at) && { before: String(before.at(-1) ?? view.at) }) }, before.length ? 3_600_000 : 10_000);
  return <Card wide title="Connection log" note="Traffic between two devices on the same network usually stays on the switch, so the gateway only sees a little of it.">
    {Object.keys(view).length > 0 && <p className="notice row"><span>Showing only {view.place ? `connections with ${view.place}` : view.attempt ? attemptText(view.attempt) : view.peers ? 'direct connections to unnamed addresses' : view.scan ? `what this device tried ${view.scan.startsWith('port:') ? `on port ${view.scan.slice(5)}` : `at ${view.scan.slice(5)}`}` : view.listed ? `connections that reached something on the ${view.listed} list` : view.dns ? `DNS connections to ${view.dns}` : 'the connections you chose'}{view.from && `, from ${dateTime(Number(view.from))}`}{view.at && `, up to ${dateTime(Number(view.at))}`}. Anything older than the period selected above isn't included.</span><button onClick={clear}>Show everything</button></p>}
    <div className="filters"><input type="search" placeholder="Search device, DNS name, IP, network owner, port, app or country code" value={text} onChange={(e) => setText(e.target.value)} aria-label="Search" />
      <select value={kind} onChange={(e) => setKind(e.target.value)} aria-label="Traffic type">{KINDS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select>
      <select value={action} onChange={(e) => setAction(e.target.value)} aria-label="Result"><option value="all">Allowed and blocked</option><option value="allowed">Allowed</option><option value="blocked">Blocked</option></select></div>
    <State state={state}>{(d) => <><Table empty="No matching connections." rows={d.rows} columns={[
      { label: 'Time', cell: (r) => <span title={dateTime(r.time)}>{filters.range === '1h' ? clock(r.time) : dateTime(r.time)}</span> }, { label: 'Device', cell: (r) => <>{r.name}<small>{r.device_ip}</small></> },
      { label: '', cell: (r) => r.direction === 'incoming' ? '←' : '→' }, { label: 'Other end', cell: (r) => <Remote ip={r.remote_ip} domain={r.domain} inferred={r.inferred} name={r.remote_name} owner={r.owner} listed={r.listed} /> },
      { label: 'Country', cell: (r) => r.country ? countryName(r.country) : '' }, { label: 'Service', cell: (r) => <>{r.app ?? r.service ?? ''}<small>{r.protocol}{r.port ? `/${r.port}` : ''}</small></> },
      { label: 'Times', right: true, cell: (r) => num(r.count) }, { label: 'Data', right: true, cell: (r) => <>{bytes(r.bytes)}{r.up != null && r.kind === 'external' && r.action !== 'blocked' && <small>{bytes(r.up)} sent</small>}</> }, { label: 'Result', cell: (r) => <><Action value={r.action} />{(r.threat || r.policy && r.action === 'blocked') && <small>{r.policy}{r.threat && <> {r.threat}</>}</small>}</> }, { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ flow: r.id }} /></span> }]} />
      <p className="foot buttons">{before.length > 0 && <button onClick={() => setBefore(before.slice(0, -1))}>Newer</button>}{d.rows.length === 200 && <button onClick={() => setBefore([...before, d.rows.at(-1).time])}>Older</button>}</p></>}</State>
  </Card>;
}
