import { useState } from 'react';
import { ago, num, params, post, useData, type Filters, type Show } from './lib';
import { Bars, Card, Remote, State, Table } from './ui';

export function Dns({ filters, show, open }: { filters: Filters; show: Show; open: (device: string) => void }) {
  const [tick, setTick] = useState(0);
  const state = useData('/api/dns', { ...params(filters), v: String(tick) });
  const mark = async (path: string, r: any) => { await post(path, { device: r.device, key: `dns:${r.provider}` }); setTick((t) => t + 1); };
  return <State state={state}>{(d) => {
    const outside = d.rows.filter((r: any) => r.kind === 'external'), inside = d.rows.filter((r: any) => r.kind !== 'external');
    const services = new Map<string, any>();
    for (const r of outside) { const s = services.get(r.provider) ?? { label: r.provider, value: 0, id: r.provider, sub: d.chosen && !r.bypass ? 'your choice' : undefined }; s.value += r.flows; services.set(r.provider, s); }
    const using = d.chosen?.providers.length ? d.chosen.providers.join(' and ') : d.chosen?.servers.join(', ');
    return <>
      <p className="intro">Which DNS service each device uses. {!d.chosen ? 'Checking which one your gateway uses…' : <>Your gateway uses <b>{using || "your internet provider's DNS"}</b>, so devices should ask the gateway{using && <> or {using}</>}. Anything else skips the filtering and logging you've set up.</>}</p>
      <Card wide title="Bypassing your DNS" note="Each device alerts once per service. Mark it as expected if it's fine, such as a speaker with a fixed DNS server."><Table empty="No device is bypassing your DNS in this period." rows={d.bypass.map((r: any) => ({ ...r, id: `${r.device} ${r.provider}` }))} columns={[
        { label: 'Device', cell: (r) => <button className="link" onClick={() => open(r.device)}>{r.name}</button> }, { label: 'Service', cell: (r) => <><b>{r.provider === r.ips[0] ? 'Unrecognised server' : r.provider}</b><small>{r.ips.slice(0, 3).join(', ')}{r.ips.length > 3 && ` and ${r.ips.length - 3} more`}</small></> },
        { label: 'How', cell: (r) => r.types.join(', ') }, { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Blocked', right: true, cell: (r) => num(r.blocked) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) },
        { label: '', right: true, cell: (r) => <span className="buttons end"><button onClick={() => show({ device: r.device, dns: r.provider })}>Show connections</button>
          {r.expected ? <button aria-pressed="true" title="Click to treat this as a bypass again" onClick={() => mark('/api/unexpect', r)}>Expected</button> : <button title="Stop alerting on this for this device" onClick={() => mark('/api/expect', r)}>Mark expected</button>}</span> }]} /></Card>
      <Card title="Outside DNS services in use"><Bars empty="No device is using an outside DNS service directly." onPick={(dns) => show({ dns })} rows={[...services.values()].sort((a, b) => b.value - a.value).slice(0, 12)} /></Card>
      <Card title="Using DNS inside your network"><Table empty="None recorded in this period." rows={inside} columns={[{ label: 'Device', cell: (r) => r.name }, { label: 'DNS server', cell: (r) => <Remote ip={r.ip} domain={r.kind === 'gateway' ? 'Gateway' : null} /> },
        { label: 'Connections', right: true, cell: (r) => num(r.flows) }, { label: 'Last seen', right: true, cell: (r) => ago(r.last) }]} /></Card>
      <p className="intro">Encrypted DNS over HTTPS looks like ordinary web traffic, so only well-known services can be spotted. The gateway doesn't share the names being looked up, and can't tell your Control D or NextDNS profile from someone else's.</p>
    </>;
  }}</State>;
}
