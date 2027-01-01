import { useState } from 'react';
import { ago, bytes, countryName, dateTime, num, params, useData, type Filters } from './lib';
import { Card, Remote, State, Table, TimelineButton } from './ui';

export function Inbound({ filters, open }: { filters: Filters; open: (device: string) => void }) {
  const state = useData('/api/inbound', params(filters)), [picked, setPicked] = useState<string | null>(null);
  const devices = (r: any, certain: boolean) => r.devices.length ? <>{r.devices.map((d: any, i: number) => <span key={d.id}>{i > 0 && ', '}<button className="link" onClick={(e) => { e.stopPropagation(); open(d.id); }}>{d.name}</button></span>)}
    {!certain && <i className="likely" title="The gateway doesn't say which device this reached. This is the device whose own traffic matches.">likely</i>}</> : <span className="soft">Not known</span>;
  return <State state={state}>{(d) => {
    const group = d.groups.find((g: any) => g.id === picked), w = d.ways;
    return <Card wide title="Let in from outside" note="Connections logged as coming in from the internet and allowed. Sent is what your device sent back. Choose a row to see who connected.">
      {w && <p className={`notice${w.upnp || w.forwards.length || w.rules.length ? '' : ' ok'}`}><b>What can let connections in:</b>{' '}
        {w.upnp ? 'UPnP is on, so devices can open ports themselves without asking you' : 'UPnP is off'}; {w.forwards.length ? `port forwards: ${w.forwards.map((f: any) => `${f.name} (${f.port} to ${f.to})`).join(', ')}` : 'no port forwards'}; {w.rules.length ? `firewall rules: ${w.rules.join(', ')}` : 'no firewall rules of your own'}.</p>}
      <Table empty="Nothing was let in during this period." rows={d.groups} onRow={(r) => setPicked(picked === r.id ? null : r.id)} columns={[
        { label: 'Port', cell: (r) => <><b>{r.id}</b>{Date.now() - r.first < 7 * 86_400_000 && <span className="tag new">New this week</span>}{r.usual && <small>usually {r.usual}</small>}</> },
        { label: 'Reached', cell: (r) => devices(r, r.certain) }, { label: 'Allowed by', cell: (r) => r.policies.length ? r.policies.join(', ') : <span className="soft">Already tracked connection</span> },
        { label: 'Addresses', right: true, cell: (r) => num(r.sources) }, { label: 'Countries', right: true, cell: (r) => num(r.countries) }, { label: 'Connections', right: true, cell: (r) => num(r.flows) },
        { label: 'Data', right: true, cell: (r) => bytes(r.bytes) }, { label: 'Sent', right: true, cell: (r) => r.sent == null ? '–' : bytes(r.sent) }, { label: 'First seen', right: true, cell: (r) => ago(r.first) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }]} />
      {group && <div className="inside"><header className="row"><h2>Who connected on {group.id}</h2><button onClick={() => setPicked(null)}>Close</button></header>
        {group.sources > group.list.length && <p className="foot">Showing the busiest {num(group.list.length)} of {num(group.sources)} addresses.</p>}
        <Table empty="None." rows={group.list.map((s: any) => ({ ...s, id: `${s.ip} ${s.devices[0]?.id}` }))} columns={[
          { label: 'From', cell: (r) => <Remote ip={r.ip} domain={r.domain} inferred={1} owner={r.owner} listed={r.listed} /> }, { label: 'Country', cell: (r) => countryName(r.country) }, { label: 'Reached', cell: (r) => devices(r, r.certain) },
          { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Data', right: true, cell: (r) => bytes(r.bytes) }, { label: 'Sent', right: true, cell: (r) => r.sent == null ? '–' : bytes(r.sent) },
          { label: 'Last seen', right: true, cell: (r) => <span title={dateTime(r.last)}>{ago(r.last)}</span> }, { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ ip: r.ip, at: String(r.last) }} /></span> }]} /></div>}
    </Card>;
  }}</State>;
}
