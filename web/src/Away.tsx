import { useState } from 'react';
import { ago, dateTime, post, useData } from './lib';
import { Card, Empty, State, Table } from './ui';

const LIMITS = [[15, '15 minutes'], [30, '30 minutes'], [60, '1 hour'], [240, '4 hours'], [720, '12 hours'], [1440, '1 day'], [2880, '2 days'], [10_080, '1 week']] as const;
const span = (ms: number) => { const m = Math.max(1, Math.round(ms / 60_000)); return m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m / 60)} h${m % 60 ? ` ${m % 60} min` : ''}` : `${Math.round(m / 1440)} d`; };
const save = (device: string, minutes: number) => post('/api/watch', { device, minutes: String(minutes) });
const Limit = ({ value, label, off, onChange }: { value: number; label: string; off?: boolean; onChange: (minutes: number) => void }) =>
  <select aria-label={label} value={value} onChange={(e) => onChange(Number(e.target.value))}>{off && <option value={0}>Don't alert</option>}{LIMITS.map(([m, l]) => <option key={m} value={m}>{l}</option>)}</select>;
const Status = ({ r }: { r: any }) => r.online ? <span className="tag ok">● Online</span> : <><span className="tag">Offline</span><small>last seen {ago(r.last_seen)}</small></>;
const name = (r: any) => <><b>{r.name}</b><small>{r.ip}</small></>;
const longest = (r: any) => r.longest ? span(r.longest) : '–';

export function Important({ open }: { open: (id: string) => void }) {
  const [tick, setTick] = useState(0), [picked, setPicked] = useState<Record<string, number>>({});
  const state = useData('/api/away', { v: String(tick) });
  const set = async (pairs: [string, number][]) => { for (const [id, minutes] of pairs) await save(id, minutes); setTick((t) => t + 1); };
  return <State state={state}>{(d) => {
    const limit = (r: any) => picked[r.id] ?? r.minutes;
    return <Card wide title="Important devices" note={`Get an alert when one of these is away for longer than you allow. Time away has been recorded since ${dateTime(d.since)}.`}>
      <Table empty="None chosen yet. Add one below." rows={d.watched} columns={[
        { label: 'Device', cell: name }, { label: 'Status', cell: (r) => <Status r={r} /> }, { label: 'Longest away in 30 days', right: true, cell: longest },
        { label: 'Alert after', cell: (r) => <Limit label={`Alert after, for ${r.name}`} value={r.minutes} onChange={(m) => set([[r.id, m]])} /> },
        { label: '', right: true, cell: (r) => <span className="buttons"><button onClick={() => open(r.id)}>Profile</button><button onClick={() => set([[r.id, 0]])}>Remove</button></span> }]} />
      <p className="foot"><select aria-label="Add an important device" value="" onChange={(e) => set([[e.target.value, 30]])}><option value="">Add a device…</option>{d.others.map((r: any) => <option key={r.id} value={r.id}>{r.name}{r.ip && ` (${r.ip})`}</option>)}</select></p>
      {d.suggested.length > 0 && <div className="inside"><h2>Suggested</h2><p className="soft">Chosen by name and maker, with a limit that allows for how long each is usually away. One that is offline now may alert as soon as you add it.</p>
        <Table empty="" rows={d.suggested} columns={[
          { label: 'Device', cell: name }, { label: 'Looks like', cell: (r) => r.kind }, { label: 'Status', cell: (r) => <Status r={r} /> }, { label: 'Longest away in 30 days', right: true, cell: longest },
          { label: 'Alert after', cell: (r) => <Limit label={`Alert after, for ${r.name}`} value={limit(r)} onChange={(m) => setPicked({ ...picked, [r.id]: m })} /> },
          { label: '', right: true, cell: (r) => <span className="buttons"><button onClick={() => set([[r.id, limit(r)]])}>Add</button><button title="Don't suggest this device again" onClick={() => set([[r.id, 0]])}>Leave out</button></span> }]} />
        <p className="foot"><button onClick={() => set(d.suggested.map((r: any) => [r.id, limit(r)]))}>Add all {d.suggested.length}</button></p></div>}
    </Card>;
  }}</State>;
}

export function OnlineRecord({ id, minutes, rows, since, done }: { id: string; minutes: number; rows: any[]; since: number; done: () => void }) {
  return <Card wide title="Time away" note={since ? `When this device left your network and returned. Recorded since ${dateTime(since)}.` : undefined}>
    <p className="row"><label>Alert if it is away for longer than <Limit off label="Alert if away for longer than" value={minutes} onChange={async (m) => { await save(id, m); done(); }} /></label></p>
    {rows.length ? <Table empty="" rows={rows.map((r) => ({ ...r, id: r.left_at }))} columns={[{ label: 'Left', cell: (r) => dateTime(r.left_at) }, { label: 'Returned', cell: (r) => r.returned ? dateTime(r.returned) : 'Not yet' }, { label: 'Away for', right: true, cell: (r) => span((r.returned ?? Date.now()) - r.left_at) }]} /> : <Empty>It hasn't been away.</Empty>}
  </Card>;
}
