import { StrictMode, useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { Behaviour, Profile } from './Behaviour';
import { Checkins } from './Checkins';
import { Connections } from './Connections';
import { Dns } from './Dns';
import { LiveMap } from './Globe';
import { ago, EVENT_KEYS, post, type EventView, type Filters, type LogView, type Show, useData } from './lib';
import { Devices, Log, Overview, Security } from './pages';
import { Timeline } from './Timeline';
import { Trends } from './Trends';
import { Uploads } from './Uploads';
import { Weekly } from './Weekly';
import './styles.css';

const PAGES = [['overview', 'Overview'], ['week', 'Weekly summary'], ['live', 'Live map'], ['connections', 'Connections'], ['dns', 'DNS'], ['checkins', 'Check-ins'], ['devices', 'Devices'], ['uploads', 'Uploads'], ['behaviour', 'Behaviour'], ['security', 'Security'], ['trends', 'Attack trends'], ['log', 'Log']] as const;
const RANGES = [['1h', 'Last hour'], ['24h', 'Last 24 hours'], ['7d', 'Last 7 days'], ['14d', 'Last 14 days'], ['30d', 'Last 30 days'], ['1y', 'Last year']];
function read() {
  const [page, query] = location.hash.slice(1).split('?'), p = new URLSearchParams(query);
  return { page: page === 'timeline' || PAGES.some(([k]) => k === page) ? page! : 'overview', range: RANGES.some(([k]) => k === p.get('range')) ? p.get('range')! : '24h', device: p.get('device') ?? '', week: p.get('week') ?? '',
    log: Object.fromEntries(['kind', 'action', 'q', 'at', 'dns', 'listed', 'scan', 'peers', 'attempt', 'from', 'place'].flatMap((k) => p.get(k) ? [[k, p.get(k)!]] : [])) as LogView,
    event: Object.fromEntries(EVENT_KEYS.flatMap((k) => p.get(k) ? [[k, p.get(k)!]] : [])) as EventView };
}

function App() {
  const [view, setView] = useState(read);
  const [tick, setTick] = useState(0);
  useEffect(() => { const f = () => setView(read()); addEventListener('hashchange', f); return () => removeEventListener('hashchange', f); }, []);
  const go = useCallback((change: Partial<Filters & { page: string }>) => {
    const v = { ...read(), ...change };
    location.hash = `${v.page}?${new URLSearchParams({ range: v.range, ...(v.device && { device: v.device }) })}`;
  }, []);
  // Opens the log on exactly these connections. Only the log keeps these filters.
  const show = useCallback<Show>(({ device, range, ...log }) => {
    const v = read();
    location.hash = `log?${new URLSearchParams({ range: range ?? v.range, ...((device ?? v.device) && { device: device ?? v.device }), ...log } as Record<string, string>)}`;
    scrollTo(0, 0);
  }, []);
  const { data: status, error } = useData('/api/status', { v: String(tick) }, 10_000);
  const dismiss = async (id?: string) => { await post('/api/dismiss', id ? { id } : {}); setTick((t) => t + 1); };
  const expected = async (a: any) => {
    await Promise.all(JSON.parse(a.signals).map((s: any) => post('/api/expect', { device: a.device, key: s.key, value: String(s.value) })));
    await dismiss(a.id);
  };
  const filters = { range: view.range, device: view.device };
  const failing = Object.entries(status?.sources ?? {}).filter(([, s]: any) => !s.ok) as [string, any][];
  return <>
    <header className="top"><h1>Network security</h1>
      <nav>{PAGES.map(([k, l]) => <a key={k} href={`#${k}`} aria-current={view.page === k ? 'page' : undefined} onClick={(e) => { e.preventDefault(); go({ page: k }); }}>{l}{k === 'overview' && status?.alerts.length > 0 && <span className="badge">{status.alerts.length}</span>}</a>)}</nav>
      {view.page !== 'timeline' && view.page !== 'week' && <div className="controls">
        <select aria-label="Device" value={view.device} onChange={(e) => go({ device: e.target.value })}><option value="">All devices</option>
          {view.device && !status?.devices.some((d: any) => d.id === view.device) && <option value={view.device}>{view.device}</option>}
          {status?.devices.map((d: any) => <option key={d.id} value={d.id}>{d.name}</option>)}</select>
        {view.page !== 'live' && view.page !== 'checkins' && <select aria-label="Period" value={view.range} onChange={(e) => go({ range: e.target.value })}>{RANGES.map(([k, l]) => <option key={k} value={k}>{l}</option>)}</select>}
      </div>}</header>
    <main>
      {error && <p className="notice bad">The dashboard server isn't answering: {error}</p>}
      {status?.backfilling && <p className="notice">Loading earlier history from the gateway. Totals will keep rising until it finishes.</p>}
      {failing.map(([name, s]) => <p key={name} className="notice bad">{name.startsWith('threat list') ? `Problem with the ${name.slice(12)} threat list: ${s.error}. Any earlier copy is still in use.` : name === 'network owners' ? `Can't update the list of network owners: ${s.error}. Trying again within the hour.` : `Can't read ${name} from the gateway: ${s.error}.`} {name === 'flows' && status.flowsUntil > 0 && `Last updated ${ago(status.flowsUntil)}.`}</p>)}
      <div className="grid">
        {view.page === 'overview' && <Overview filters={filters} status={status} dismiss={dismiss} expected={expected} show={show} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'week' && <Weekly week={view.week} show={show} open={(device) => go({ page: 'devices', device })} go={(page) => go({ page, device: '', range: '7d' })}
          pick={(week) => { location.hash = `week?${new URLSearchParams({ range: view.range, ...(view.device && { device: view.device }), week: String(week) })}`; }} />}
        {view.page === 'live' && <LiveMap filters={filters} />}
        {view.page === 'connections' && <Connections filters={filters} setDevice={(device) => go({ device })} />}
        {view.page === 'dns' && <Dns filters={filters} show={show} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'checkins' && <Checkins filters={filters} show={show} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'devices' && (view.device ? <Profile key={view.device} id={view.device} go={go} /> : <Devices filters={filters} open={(device) => go({ device })} />)}
        {view.page === 'uploads' && <Uploads filters={filters} show={show} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'behaviour' && <Behaviour device={view.device} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'security' && <Security filters={filters} show={show} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'trends' && <Trends filters={filters} show={show} />}
        {view.page === 'timeline' && <Timeline key={JSON.stringify({ ...view.event, mins: '', home: '' })} event={view.event} show={show} open={(device) => go({ page: 'devices', device })} />}
        {view.page === 'log' && <Log key={JSON.stringify(view.log)} filters={filters} view={view.log} clear={() => go({})} />}
      </div>
    </main>
  </>;
}
createRoot(document.getElementById('root')!).render(<StrictMode><App /></StrictMode>);
