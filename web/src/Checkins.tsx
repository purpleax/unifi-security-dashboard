import { useState } from 'react';
import { ago, bytes, countryName, dateTime, num, post, useData, type Filters, type Show } from './lib';
import { Card, Listed, State, Table, TimelineButton } from './ui';

const every = (ms: number) => ms < 90_000 ? 'Every minute' : ms < 5_400_000 ? `Every ${Math.round(ms / 60_000)} min` : `Every ${Math.round(ms / 360_000) / 10} h`;

export function Checkins({ filters, show, open }: { filters: Filters; show: Show; open: (device: string) => void }) {
  const [tick, setTick] = useState(0);
  const state = useData('/api/checkins', { ...(filters.device && { device: filters.device }), v: String(tick) });
  const mark = async (path: string, r: any) => { await post(path, { device: r.device, key: `checkin:${r.dest}` }); setTick((t) => t + 1); };
  return <State state={state}>{(d) => {
    const learning = !d.learned || d.learned > Date.now();
    const rows = d.rows.map((r: any) => ({ ...r, id: `${r.device} ${r.dest}` }));
    const list = (running: boolean) => rows.filter((r: any) => r.running === running).sort((a: any, b: any) => Number(b.serious) - Number(a.serious) || a.expected - b.expected || b.new - a.new || b.last - a.last);
    const table = (running: boolean, empty: string) => <Table empty={empty} rows={list(running)} columns={[
      { label: 'Device', cell: (r) => <button className="link" onClick={() => open(r.device)}>{r.name}</button> },
      { label: 'Contacts', cell: (r) => <span className="remote"><b>{r.dest}</b>{r.dest !== r.ip && <code>{r.ip}</code>}{r.listed && <Listed on={r.listed} />}{r.new && !r.expected ? <span className="tag new">New</span> : null}<small>{[r.owner, countryName(r.country)].filter(Boolean).join(' · ')}</small></span> },
      { label: 'How often', cell: (r) => <>{every(r.every)}<small>{Math.round(r.regular * 100)}% on time</small></> },
      { label: 'Contacts made', right: true, cell: (r) => <>{num(r.contacts)}<small>over {Math.round(r.lasted / 3_600_000)} h</small></> },
      { label: 'Sent each time', right: true, cell: (r) => bytes(r.sent) }, { label: 'Port', cell: (r) => r.ports },
      { label: 'Result', cell: (r) => r.blocked === 1 ? <span className="tag bad">✕ Blocked</span> : r.blocked ? 'Partly blocked' : <span className="tag">Allowed</span> },
      { label: 'Started', right: true, cell: (r) => <span title={dateTime(r.first)}>{ago(r.first)}</span> }, { label: 'Last contact', right: true, cell: (r) => ago(r.last) },
      { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ device: r.device, at: String(r.last) }} /><button onClick={() => show({ device: r.device, range: '7d', q: r.dest })}>Show connections</button>
        {r.expected ? <button aria-pressed="true" title="Click to stop treating this as expected" onClick={() => mark('/api/unexpect', r)}>Expected</button> : <button title="You know what this is" onClick={() => mark('/api/expect', r)}>Mark expected</button>}</span> }]} />;
    return <>
      <p className="intro">Devices that contact the same place at steady intervals. Most are harmless, such as a hub keeping in touch with its app, but malware does it too. Look for a device or destination you don't recognise. {!d.checked ? 'The first check runs within a few minutes.'
        : learning ? `Still learning what's normal${d.learned ? ` until ${dateTime(d.learned)}` : ''}. Until then, nothing is marked as new.` : 'New ones are marked.'} Only a check-in to something on a threat list raises an alert.</p>
      <Card wide title="Happening now">{table(true, d.checked ? 'No regular check-ins at the moment.' : 'Not checked yet.')}</Card>
      <Card wide title="Stopped" note="Seen in the last 90 days. A device that is switched off or asleep appears here too.">{table(false, 'None.')}</Card>
    </>;
  }}</State>;
}
