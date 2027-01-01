import { useState } from 'react';
import { bytes, clock, countryName, dateTime, num, openTimeline, useData, type EventView, type Show } from './lib';
import { Card, Empty, Listed, State } from './ui';

const DAY = 86_400_000;
const RANGES: [string, number][] = [['1h', DAY / 24], ['24h', DAY], ['7d', 7 * DAY], ['14d', 14 * DAY], ['30d', 30 * DAY]];
// The shortest period in the log that still reaches back this far, with a minute to spare.
const reach = (t: number) => RANGES.find(([, ms]) => Date.now() - ms + 60_000 < t)?.[0] ?? '1y';
const day = (t: number) => new Date(t).toLocaleDateString([], { day: 'numeric', month: 'short' });
const lasted = (ms: number) => ms < 1000 ? '' : ms < 90_000 ? `${Math.round(ms / 1000)} sec` : ms < 5_400_000 ? `${Math.round(ms / 60_000)} min` : `${Math.round(ms / 360_000) / 10} h`;
const times = (n: number) => n === 1 ? 'once' : n === 2 ? 'twice' : `${num(n)} times`;

export function Timeline({ event, show, open }: { event: EventView; show: Show; open: (device: string) => void }) {
  const [all, setAll] = useState(false);
  const { mins = '15', home, ...which } = event;
  const state = useData('/api/timeline', { ...which, mins, ...(home && { home }) }, 60_000);
  const change = (c: EventView) => openTimeline({ ...event, ...c }, true);
  return <State state={state}>{(d) => {
    const f = d.event.flow, where = f && (f.domain ?? f.ip), who = d.name ?? 'your network';
    const described = f && (f.incoming ? `${where}${f.owner ? ` (${f.owner})` : ''} to ${f.name}` : `${f.name} to ${where}${f.owner ? ` (${f.owner})` : ''}`);
    const title = d.event.title ?? (f ? `${f.blocked ? 'Blocked' : 'Allowed'}${f.blocked && f.policy ? `: ${f.policy}` : ' connection'}` : who);
    const exact = (r: any) => show({ device: r.device, place: r.place, action: r.blocked ? 'blocked' : 'allowed', kind: r.incoming ? 'incoming' : 'outgoing', from: String(r.first), at: String(r.end + 1), range: reach(r.first) });
    const period = (x: any) => day(x.first) === day(x.last) ? `on ${day(x.first)}` : `between ${day(x.first)} and ${day(x.last)}`;
    const address = (action: string) => () => show({ device: '', q: f.ip, action, range: '1y' });
    const sentence = (x: any): [string, (() => void) | null] =>
      x.type === 'before' ? [`${f.name} connected to ${x.label}${x.owner ? `, also run by ${x.owner},` : ''} ${x.seconds ? `${x.seconds} ${x.seconds === 1 ? 'second' : 'seconds'} before this` : 'at the same moment'}`, () => openTimeline({ flow: x.flow })]
        : x.type === 'blocked' ? [`${x.ip} was blocked ${times(x.n)} on ${x.devices === 1 ? 'one device' : `${num(x.devices)} of your devices`}, ${period(x)}`, address('blocked')]
          : x.type === 'once' ? ['This is the only time this address was blocked', null]
            : x.type === 'never' ? ['No device has an allowed connection to this address on record', null]
              : x.type === 'allowed' ? [`${x.devices === 1 ? 'One device has' : `${num(x.devices)} of your devices have`} allowed connections with this address on record, ${period(x)}`, address('allowed')]
                : x.type === 'first' ? [`This was the first time ${f.name} contacted ${x.site}`, null]
                  : x.type === 'listed' ? [x.list === 'IPsum' ? 'The address is on IPsum, a list of addresses other people have reported. That is not proof of a problem' : `It is on the ${x.list} threat list`, null]
                    : [`${num(x.n)} other ${x.n === 1 ? 'connection was' : 'connections were'} blocked around this time`, null];
    const line = (r: any) => {
      if (r.type !== 'flow') {
        const text = r.type === 'left' ? `${r.name} left the network` : r.type === 'returned' ? `${r.name} returned to the network` : r.title;
        return <li key={r.id}><time title={dateTime(r.t)}>{clock(r.t)}</time><span className="sign" aria-hidden="true">{r.type === 'alert' ? '!' : r.type === 'left' ? '○' : '●'}</span><div>{text}{r.detail && <small>{r.detail}</small>}</div><span /></li>;
      }
      const many = r.addresses > 1 && !r.site ? `${r.label}, ${num(r.addresses)} addresses` : r.label;
      const open = lasted(r.end - Math.max(r.t, 0));
      return <li key={`${r.id}`} className={r.blocked ? 'blocked' : ''}><time title={dateTime(r.t)}>{clock(r.t)}</time><span className="sign" aria-hidden="true">{r.blocked ? '✕' : r.incoming ? '←' : '→'}</span>
        <button className="plain" onClick={() => exact(r)}><span>{r.blocked && 'Blocked: '}{d.home && (r.incoming ? <>{many} to <b>{r.name}</b></> : <><b>{r.name}</b> to {many}</>)}{!d.home && (r.incoming ? `${many} came in` : many)}{r.fresh && <span className="tag new">First time</span>}{r.listed && <Listed on={r.listed} />}</span>
          <small>{[r.owner !== r.label && r.owner, r.country && countryName(r.country), r.ports.length > 0 && `port ${r.ports.join(', ')}`, r.blocked ? r.policy : open && `${r.rows > 1 ? 'over' : 'open for'} ${open}`, r.rows > 1 && `${num(r.rows)} connections`, r.t < d.from && 'already open'].filter(Boolean).join(' · ')}</small></button>
        <span className="soft">{r.blocked ? times(r.count) : bytes(r.bytes)}</span></li>;
    };
    const minor = d.rows.filter((r: any) => r.minor).length, rows = d.rows.filter((r: any) => all || !r.minor);
    const now = <li key="event" className="event"><time title={dateTime(d.at)}>{clock(d.at)}</time><span className="sign" aria-hidden="true">{f?.blocked ? '✕' : '●'}</span>
      <div><b>{f ? `${f.blocked ? 'Blocked: ' : ''}${described}` : title}</b><small>{f ? [f.country && countryName(f.country), f.port && `port ${f.port}`, f.blocked && f.policy].filter(Boolean).join(' · ') : d.event.detail}</small></div><span>This event</span></li>;
    return <>
      <div className="wide row"><div><h2>{title}</h2><p className="soft">{[described, dateTime(d.at)].filter(Boolean).join(' · ')}</p></div>
        <div className="buttons"><button onClick={() => history.back()}>Back</button>
          <select aria-label="Time either side" value={mins} onChange={(e) => change({ mins: e.target.value })}><option value="5">5 minutes either side</option><option value="15">15 minutes either side</option><option value="60">1 hour either side</option></select>
          {d.device && <select aria-label="Devices" value={home ?? ''} onChange={(e) => change({ home: e.target.value || undefined })}><option value="">Only {d.name}</option><option value="1">Whole home</option></select>}
          {d.device && d.device !== 'gateway' && <button onClick={() => open(d.device)}>Profile</button>}</div></div>
      {!d.detailed && <p className="notice">Most allowed connections from this time are missing. The gateway drops them after about a day, and this dashboard wasn't running soon enough to save them. A gap here doesn't mean nothing happened.</p>}
      {d.unfinished && <p className="notice">This period isn't fully recorded yet. Connections appear once the gateway reports them.</p>}
      <Card wide title="What stands out" note={d.facts.length ? undefined : f ? 'Nothing stands out around this event.' : 'This event isn\'t about one connection, so see what happened around it.'}>
        {d.facts.length > 0 && <ul className="facts">{d.facts.map((x: any) => { const [text, go] = sentence(x); return <li key={x.type}>{go ? <button className="link" onClick={go}>{text}</button> : text}</li>; })}</ul>}</Card>
      <Card wide title="What happened, in order" note={`${dateTime(d.from)} to ${dateTime(d.to)}. Close together in time doesn't mean connected. Choose a row to see its connections in the log.`}>
        <ol className="timeline">{rows.filter((r: any) => r.t <= d.at).map(line)}{now}{rows.filter((r: any) => r.t > d.at).map(line)}</ol>
        {!d.rows.length && <Empty>Nothing else was recorded around this time.</Empty>}
        {minor > 0 && <p className="foot row"><span>{d.home ? `${num(minor)} other ${minor === 1 ? 'entry' : 'entries'} from across your home` : `${num(minor)} routine ${minor === 1 ? 'entry' : 'entries'} inside your home, such as DNS lookups`}</span><button aria-expanded={all} onClick={() => setAll(!all)}>{all ? 'Hide' : 'Show'}</button></p>}
      </Card>
    </>;
  }}</State>;
}
