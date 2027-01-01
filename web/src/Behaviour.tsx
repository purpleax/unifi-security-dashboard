import { useState } from 'react';
import { ago, bytes, countryName, dateTime, num, post, useData } from './lib';
import { TimeAway } from './Away';
import { Bars, Card, Empty, State, Table, TimeChart, TimelineButton } from './ui';

const VOLUMES = [['up', 'Uploaded', bytes], ['connections', 'Connections', num], ['destinations', 'Destinations', num], ['blocked', 'Blocked', num]] as const;
const day = (t: number) => new Date(t).toLocaleDateString([], { weekday: 'short', day: 'numeric', month: 'short' });
export function keyName(key: string) {
  const [kind, value] = [key.split(':')[0]!, key.slice(key.indexOf(':') + 1)];
  return kind === 'country' ? `Contact with ${countryName(value)}` : kind === 'port' ? `Use of ${value}` : kind === 'dns' ? `Use of ${value} for DNS` : kind === 'checkin' ? `Regular check-ins to ${value}` : kind === 'scan' ? (value.startsWith('port:') ? `Trying many addresses on port ${value.slice(5)}` : `Trying many ports on ${value.slice(5)}`) : kind === 'hour' ? `Busy around ${value.padStart(2, '0')}:00`
    : ({ up: 'Large uploads', peers: 'Swapping data with many strangers', connections: 'Many connections', destinations: 'Many destinations', blocked: 'Many blocked connections' } as Record<string, string>)[kind] ?? key;
}

function Signals({ device, signals, done }: { device: string; signals: any[]; done: () => void }) {
  return <ul className="signals">{signals.map((s) => <li key={s.key} className={s.expected ? 'faded' : ''}><span>{s.text}</span>
    {s.expected ? <span className="tag">Expected</span> : <button title="Treat this as normal for this device" onClick={async () => { await post('/api/expect', { device, key: s.key, value: String(s.value) }); done(); }}>Expected</button>}</li>)}</ul>;
}
const Expected = ({ rows, done, showDevice }: { rows: any[]; done: () => void; showDevice?: boolean }) => <Table empty="Nothing marked as expected yet." rows={rows.map((r) => ({ ...r, id: `${r.device} ${r.key}` }))} columns={[
  ...(showDevice ? [{ label: 'Device', cell: (r: any) => r.name }] : []), { label: 'Behaviour', cell: (r) => <>{keyName(r.key)}{r.key === 'up' && <small>up to {bytes(r.value * 2)} a day</small>}</> },
  { label: 'Added', cell: (r) => ago(r.added) }, { label: '', right: true, cell: (r) => <button onClick={async () => { await post('/api/unexpect', { device: r.device, key: r.key }); done(); }}>Remove</button> }]} />;

export function Behaviour({ device, open }: { device: string; open: (id: string) => void }) {
  const [tick, setTick] = useState(0), [minor, setMinor] = useState(false);
  const state = useData('/api/behaviour', { v: String(tick) }, 60_000), again = () => setTick((t) => t + 1);
  return <State state={state}>{(d) => {
    const mine = d.found.filter((a: any) => !device || a.device === device), notable = mine.filter((a: any) => a.notable), rows = minor ? mine : notable;
    const preview = d.learnDays < d.needed;
    return <>
      <p className="intro">What each device normally does, learned from its own history, and the days that differed. Choose a device's name to see its profile.</p>
      <Card wide title="Unusual days in the last 30" note={`${num(notable.length)} from ${num(d.judged)} device-days checked, using ${d.watched} full days of history.${preview ? ` Devices get ${d.learnDays} days to learn for now instead of ${d.needed}, so expect more harmless entries.` : ''} For looking into, not alerts.`}>
        <label className="check"><input type="checkbox" checked={minor} onChange={(e) => setMinor(e.target.checked)} /> Also show single minor signals ({num(mine.length - notable.length)})</label>
        <Table empty={d.judged ? 'Nothing unusual found.' : 'Nothing to check yet. This needs a few full days of history.'} rows={rows.map((r: any) => ({ ...r, id: `${r.device} ${r.day}` }))} columns={[
          { label: 'Day', cell: (r) => day(r.day) }, { label: 'Device', cell: (r) => <button className="link" onClick={() => open(r.device)}>{r.name}</button> },
          { label: 'Level', cell: (r) => !r.notable ? <span className="tag">Minor</span> : r.severity === 'critical' ? <span className="tag bad">! Very unusual</span> : <span className="tag">! Unusual</span> },
          { label: 'What was different', cell: (r) => <Signals device={r.device} signals={r.signals} done={again} /> },
          { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ device: r.device, day: String(r.day), key: r.signals[0].key }} /></span> }]} />
      </Card>
      <Card wide title="Marked as expected"><Expected rows={d.expected.filter((e: any) => !device || e.device === device)} done={again} showDevice /></Card>
    </>;
  }}</State>;
}

export function Profile({ id, go }: { id: string; go: (change: any) => void }) {
  const [tick, setTick] = useState(0), again = () => setTick((t) => t + 1);
  const state = useData('/api/profile', { device: id, v: String(tick) }, 60_000);
  return <State state={state.data && state.data.device.id !== id ? { data: null, error: null } : state}>{(d) => {
    const pick = (list: any[], now: string[], name: (s: string) => string) => {
      const known = new Set(list.map((r) => r.label));
      return [...now.filter((c) => !known.has(c)).map((c) => ({ label: name(c), sub: 'new today', value: 0, id: c })), ...list.slice(0, 10).map((r) => ({ label: name(r.label), value: r.days, id: r.label }))];
    };
    const grown = VOLUMES.filter(([k]) => d.earlier[k].before != null && d.earlier[k].recent > 3 * Math.max(d.earlier[k].before, 1));
    return <>
      <div className="wide row"><div><h2>{d.device.name}</h2><p className="soft">{[d.device.online ? 'Online' : 'Offline', d.device.ip, d.device.network, d.device.vendor, d.device.first_seen && `first seen ${ago(d.device.first_seen)}`].filter(Boolean).join(' · ')}</p></div>
        <div className="buttons"><button onClick={() => go({ device: '' })}>All devices</button><button onClick={() => go({ page: 'connections' })}>Its connections</button><button onClick={() => go({ page: 'log' })}>Its log</button></div></div>
      <div className="tiles">{VOLUMES.map(([k, label, format]) => { const l = d.limits[k], over = l && d.today[k] > l.limit;
        return <div key={k}><span>{label} today</span><b className={over ? 'bad' : ''}>{over && '! '}{format(d.today[k])}</b><small>{l ? `usually ${format(l.usual)} a day, unusual above ${format(l.limit)}` : 'still learning what is usual'}</small></div>; })}</div>
      <Card wide title="Today" note={d.learning ? `Still learning: ${d.needed - d.learning} of ${d.needed} full days watched.` : d.steady ? 'A predictable device, so small changes count.' : 'A varied device, so it takes a stronger signal or several together.'}>
        {d.signals.length ? <Signals device={id} signals={d.signals} done={again} /> : <Empty>{d.learning ? 'Nothing is judged until learning finishes.' : 'Nothing unusual so far.'}</Empty>}
        {grown.map(([k, label, format]) => <p key={k} className="notice">{label} has grown: usually {format(d.earlier[k].recent)} a day this month, against {format(d.earlier[k].before)} a month earlier.</p>)}
      </Card>
      <TimeAway rows={d.absences} since={d.awaySince} />
      <Card title="Connections by day"><TimeChart daily rows={d.days} step={86_400_000} from={d.days[0].t} series={[{ key: 'connections', label: 'Allowed', color: 'var(--series)' }, { key: 'blocked', label: 'Blocked', color: 'var(--bad)' }]} /></Card>
      <Card title="Uploaded by day" note="Recorded since this feature was added."><TimeChart daily format={bytes} rows={d.days.filter((r: any) => r.uploads || r.up)} step={86_400_000} from={d.days[0].t} series={[{ key: 'up', label: 'Uploaded', color: 'var(--series)' }]} /></Card>
      <Card title="Countries" note="Days contacted in the last 30, before today."><Bars unit="d" empty="None yet." rows={pick(d.countries, d.today.countries, countryName)} /></Card>
      <Card title="Ports" note="Days used in the last 30, before today."><Bars unit="d" empty="None yet." rows={pick(d.ports, d.today.ports, (s) => s)} /></Card>
      <Card title="Regular destinations" note="Days contacted in the last 30, before today. Addresses without a name are grouped."><Bars unit="d" empty="None yet." rows={d.sites.slice(0, 12).map((r: any) => ({ label: r.label, value: r.days, id: r.label }))} /></Card>
      <Card title="Active hours" note={`Connections by hour of day over the last 30 days (${d.zone}).`}><Hours values={d.hours} /></Card>
      <Card title="Recent alerts"><Table empty="None." rows={d.alerts} columns={[{ label: 'When', cell: (r) => dateTime(r.time) }, { label: 'Alert', cell: (r) => <>{r.title}<small>{r.detail}</small></> }, { label: '', right: true, cell: (r) => <span className="buttons end"><TimelineButton event={{ alert: r.id }} /></span> }]} /></Card>
      <Card title="Marked as expected"><Expected rows={d.expected.map((e: any) => ({ ...e, device: id }))} done={again} /></Card>
    </>;
  }}</State>;
}

function Hours({ values }: { values: number[] }) {
  const max = Math.max(...values, 1);
  return <div className="hours" role="img" aria-label="Connections by hour of day">{values.map((v, h) => <div key={h} title={`${String(h).padStart(2, '0')}:00, ${num(v)} connections`}>
    <span style={{ height: `${v ? Math.max(3, v / max * 100) : 0}%` }} /><small>{h % 6 ? '' : String(h).padStart(2, '0')}</small></div>)}</div>;
}
