import { useState } from 'react';
import { ago, bytes, countryName, countryOf, num, params, useData, type Filters } from './lib';
import { Card, Empty, Remote, State, Table } from './ui';

const GROUPS = [['site', 'Site'], ['domain', 'Full DNS name'], ['ip', 'IP address'], ['owner', 'Network owner'], ['country', 'Country'], ['app', 'App']] as const;
type Link = { device: string; name: string; dest: string; flows: number; bytes: number; blocked: number; ips: number; last: number; inferred: number; country: string | null; countries: number; owner: string | null; owners: number };

export function Connections({ filters, setDevice }: { filters: Filters; setDevice: (d: string) => void }) {
  const [group, setGroup] = useState('site');
  const [open, setOpen] = useState<string | null>(null);
  const state = useData('/api/map', { ...params(filters), group });
  const fresh = useData('/api/new', params(filters));
  // A bare address says little, so its owner goes next to it.
  const named = (d: string, links: Link[]) => { const owner = /^[\d.]+$|:.*:/.test(d) && links.find((l) => l.dest === d)?.owner; return owner ? `${d} · ${owner}` : label(d); };
  const label = (d: string) => group === 'country' ? countryName(d === '??' ? null : d) : d;
  return <>
    <div className="buttons group" role="group" aria-label="Group destinations by">{GROUPS.map(([k, l]) => <button key={k} aria-pressed={group === k} onClick={() => { setGroup(k); setOpen(null); }}>{l}</button>)}</div>
    <Card wide title="Who connects where" note="Thicker lines mean more connections. Hover to trace, click a device to filter, or click a destination for its addresses.">
      <State state={state}>{(d) => <Diagram links={d.links} label={(x) => named(x, d.links)} open={open} setOpen={setOpen} setDevice={setDevice} active={filters.device} />}</State>
    </Card>
    {open && <Detail filters={filters} group={group} dest={open} label={label(open)} close={() => setOpen(null)} />}
    <Card wide title="All destinations"><State state={state}>{(d) => <Table empty="No outside connections in this period." rows={combine(d.links)} onRow={(r) => setOpen(r.id)} columns={[
      { label: 'Destination', cell: (r) => <>{label(r.id)}{r.inferred ? <i className="likely">likely</i> : null}</> },
      { label: 'Country', cell: countryOf }, ...(group === 'owner' ? [] : [{ label: 'Network owner', cell: (r: any) => r.owner ? r.owner + (r.owners > 1 ? ` +${r.owners - 1}` : '') : '' }]), { label: 'Devices', right: true, cell: (r) => num(r.devices) },
      { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Data', right: true, cell: (r) => bytes(r.bytes) },
      { label: 'Blocked', right: true, cell: (r) => num(r.blocked) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }]} />}</State></Card>
    <Card wide title="New destinations" note="First contact in this period, for devices with at least a day of earlier history."><State state={fresh}>{(d) => <Table empty="Nothing new." rows={d.rows} columns={[
      { label: 'First contact', cell: (r) => ago(r.first) }, { label: 'Device', cell: (r) => r.name }, { label: 'Destination', cell: (r) => <>{r.dest}{r.owner && <small>{r.owner}</small>}</> }]} />}</State></Card>
  </>;
}

function combine(links: Link[]) {
  const m = new Map<string, any>();
  for (const l of links) {
    const r = m.get(l.dest) ?? { id: l.dest, country: l.country, countries: l.countries, owner: l.owner, owners: l.owners, devices: 0, flows: 0, bytes: 0, blocked: 0, last: 0, inferred: 1 };
    r.devices++; r.flows += l.flows; r.bytes += l.bytes; r.blocked += l.blocked; r.last = Math.max(r.last, l.last); r.inferred &= l.inferred;
    m.set(l.dest, r);
  }
  return [...m.values()].sort((a, b) => b.flows - a.flows);
}

function Diagram({ links, label, open, setOpen, setDevice, active }: { links: Link[]; label: (d: string) => string; open: string | null; setOpen: (d: string) => void; setDevice: (d: string) => void; active: string }) {
  const [hover, setHover] = useState<string | null>(null);
  if (!links.length) return <Empty>No outside connections in this period.</Empty>;
  const dests = combine(links), devices = new Map<string, { id: string; name: string; flows: number }>();
  for (const l of links) { const d = devices.get(l.device) ?? { id: l.device, name: l.name, flows: 0 }; d.flows += l.flows; devices.set(l.device, d); }
  const left = [...devices.values()].sort((a, b) => b.flows - a.flows).slice(0, 25), right = dests.slice(0, 30);
  const ROW = 24, H = Math.max(left.length, right.length) * ROW + 12, W = 1000, X1 = 260, X2 = 690;
  const place = (n: number, i: number) => (H - n * ROW) / 2 + (i + .5) * ROW;
  const ly = new Map(left.map((d, i) => [d.id, place(left.length, i)])), ry = new Map(right.map((d, i) => [d.id, place(right.length, i)]));
  const drawn = links.filter((l) => ly.has(l.device) && ry.has(l.dest)), max = Math.max(...drawn.map((l) => l.flows), 1);
  const lit = (l: Link) => !hover || hover === `d:${l.device}` || hover === `r:${l.dest}`;
  const cut = (s: string, n: number) => s.length > n ? s.slice(0, n - 1) + '…' : s;
  const node = (id: string, x: number, y: number, text: string, flows: number, anchor: 'end' | 'start', act: () => void, on: boolean) =>
    <g key={id} className={`node${on ? ' on' : ''}${hover && hover !== id && !drawn.some((l) => lit(l) && (`d:${l.device}` === id || `r:${l.dest}` === id)) ? ' dim' : ''}`} role="button" tabIndex={0}
      onMouseEnter={() => setHover(id)} onMouseLeave={() => setHover(null)} onFocus={() => setHover(id)} onBlur={() => setHover(null)} onClick={act} onKeyDown={(e) => { if (e.key === 'Enter') act(); }}>
      <title>{`${text}: ${num(flows)} connections`}</title><rect x={anchor === 'end' ? 0 : x} y={y - ROW / 2} width={anchor === 'end' ? x : W - x} height={ROW} fill="transparent" /><circle cx={x} cy={y} r={4} />
      <text x={x + (anchor === 'end' ? -12 : 12)} y={y + 4} textAnchor={anchor}>{cut(text, anchor === 'end' ? 32 : 38)}<tspan className="count" dx={6}>{num(flows)}</tspan></text></g>;
  return <>
    <div className="legend"><span><i className="allowed" />Connections</span><span><i className="blocked" />Some or all blocked</span></div>
    <svg className="diagram" viewBox={`0 0 ${W} ${H}`}>
      {drawn.map((l) => { const a = ly.get(l.device)!, b = ry.get(l.dest)!, m = (X1 + X2) / 2;
        return <path key={l.device + l.dest} d={`M${X1},${a}C${m},${a} ${m},${b} ${X2},${b}`} className={l.blocked ? 'bad' : ''} strokeWidth={1 + Math.sqrt(l.flows / max) * 7} opacity={lit(l) ? hover ? .75 : .32 : .05} />; })}
      {left.map((d) => node(`d:${d.id}`, X1, ly.get(d.id)!, d.name, d.flows, 'end', () => setDevice(active === d.id ? '' : d.id), active === d.id))}
      {right.map((d) => node(`r:${d.id}`, X2, ry.get(d.id)!, label(d.id), d.flows, 'start', () => setOpen(d.id), open === d.id))}
    </svg>
    {(devices.size > left.length || dests.length > right.length) && <p className="foot">Showing the busiest {left.length} of {devices.size} devices and {right.length} of {num(dests.length)} destinations. The table lists every destination.</p>}
  </>;
}

function Detail({ filters, group, dest, label, close }: { filters: Filters; group: string; dest: string; label: string; close: () => void }) {
  const state = useData('/api/destination', { ...params(filters), group, dest });
  return <section className="card wide detail"><header className="row"><h2>{label}</h2><button onClick={close}>Close</button></header>
    <State state={state}>{(d) => <div className="split">
      <Table empty="No addresses." rows={d.ips} columns={[{ label: 'DNS name and IP', cell: (r) => <Remote {...r} /> }, { label: 'Country', cell: (r) => countryName(r.country) },
        { label: 'Ports', cell: (r) => (r.ports ?? '').split(',').slice(0, 4).join(', ') }, { label: 'Connections', right: true, cell: (r) => num(r.flows) }]} />
      <Table empty="No devices." rows={d.devices} columns={[{ label: 'Device', cell: (r) => r.name }, { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Data', right: true, cell: (r) => bytes(r.bytes) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }]} />
    </div>}</State></section>;
}
