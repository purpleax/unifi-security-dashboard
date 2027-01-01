import type { ReactNode } from 'react';
import { bytes, countryName, num, reach, useData, type Show } from './lib';
import { Card, Empty, State } from './ui';

const WORDS = ['no', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine'];
const few = (n: number) => WORDS[n] ?? num(n);
const upper = (s: string) => s[0]!.toUpperCase() + s.slice(1);
const many = (n: number, one: string, more: string) => `${few(n)} ${n === 1 ? one : more}`;
const list = (names: string[], most = 3) => {
  const shown = names.slice(0, most), rest = names.length - shown.length;
  return rest ? `${shown.join(', ')} and ${num(rest)} more` : shown.length > 1 ? `${shown.slice(0, -1).join(', ')} and ${shown.at(-1)}` : shown[0] ?? '';
};
const percent = (now: number, before: number) => `${num(Math.round(Math.abs(now - before) / before * 100))}%`;
const SHOWN = 12;

export function Weekly({ week, pick, show, open, go }: { week: string; pick: (week: number) => void; show: Show; open: (device: string) => void; go: (page: string) => void }) {
  // Working out a week reads over a month of history, and it changes slowly.
  const state = useData('/api/weekly', week ? { week } : {}, 600_000);
  return <State state={state}>{(d) => {
    // Days as the server counts them, which may not match this browser's time zone.
    const date = (t: number, o: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'long' }) => new Date(t).toLocaleDateString([], { ...o, timeZone: d.zone });
    const month = (t: number) => date(t, { month: 'long', year: 'numeric' });
    const span = (a: number, b: number) => `${month(a) === month(b) ? date(a, { day: 'numeric' }) : date(a)} to ${date(b)}`;
    const title = d.finished ? `Week of ${span(d.start, d.last)}` : `This week so far, from ${date(d.start, { weekday: 'long', day: 'numeric', month: 'long' })}`;
    const versus = d.finished ? 'the week before' : 'by this point last week';
    // The log for this week, or the week before for something that has stopped. It starts with no device chosen.
    const log = (r: { now?: number } | null, view: Parameters<Show>[0]) => () => {
      const [from, to] = r && !r.now ? [d.earlier, d.earlierEnd] : [d.start, d.end];
      show({ device: '', from: String(from), at: String(to), range: reach(from), ...view });
    };
    const since = (first: number, view: Parameters<Show>[0]) => () => show({ device: '', from: String(first), at: String(d.end), range: reach(first), ...view });
    const less = (f: any) => f.before && f.now ? `${f.now < f.before ? `${percent(f.now, f.before)} less` : 'more'} often: ${num(f.now)} times, ${f.now < f.before ? 'down' : 'up'} from ${num(f.before)}` : f.now ? `${num(f.now)} times, and not at all ${versus}` : `not at all, down from ${num(f.before)} times`;
    const grew = (f: any) => `${bytes(f.now)}, ${f.now < f.before ? 'down' : 'up'} from ${bytes(f.before)}`;
    const others = (f: any) => f.others ? `, and so ${f.others === 1 ? 'was one other' : `were ${few(f.others)} others`}` : '';
    const on = (n: number) => n === 1 ? 'one device' : `${few(n)} devices`;
    const sentence = (f: any): [string, () => void] =>
      f.type === 'through' ? [`${f.ip} was rated a risk by the gateway but allowed through, on ${on(f.devices)}${others(f)}`, log(null, { q: f.ip, action: 'allowed' })]
        : f.type === 'home' ? [`Your devices were blocked ${less(f)}`, log(f, { action: 'blocked', kind: 'outgoing' })]
          : f.type === 'outside' ? [`Attempts to get in were blocked ${less(f)}`, log(f, { attempt: 'all' })]
            : f.type === 'stopped' ? [`${f.ip}, an address the gateway rated a risk, was blocked on ${on(f.devices)}${others(f)}`, log(null, { q: f.ip, action: 'blocked' })]
              : f.type === 'data' ? [`Your home used ${grew(f)}`, () => go('uploads')]
                : f.type === 'up' ? [`Your home uploaded ${grew(f)}`, () => go('uploads')]
                  : f.type === 'devices' ? [`${upper(many(f.n, 'device', 'devices'))} joined the network`, () => f.device ? open(f.device) : go('devices')]
                    : [`First contact with ${list(f.keys.map(countryName))}`, () => document.getElementById('new')!.scrollIntoView({ block: 'center' })];
    const tile = (label: string, value: string, before: string | null, full = true) => <div><span>{label}</span><b className={full ? undefined : 'soft'}>{full ? value : 'Partial'}</b><small>{full ? before ?? 'nothing to compare yet' : 'not comparable yet'}</small></div>;
    const amount = (c: any) => c.type === 'blocked' ? num : bytes;
    const change = (c: any) => `${amount(c)(c.before)} → ${amount(c)(c.now)}`;
    const line = (key: string, text: ReactNode, small: ReactNode, value: ReactNode, go?: () => void) => <li key={key}><div>{go ? <button className="link" onClick={go}>{text}</button> : text}{small && <small>{small}</small>}</div><span>{value}</span></li>;
    const what = (c: any) => `${c.name}: ${c.type === 'data' ? 'data used' : c.type === 'up' ? 'uploaded' : c.countries.length ? `blocked connections to ${list(c.countries.map(countryName))}` : `blocked ${c.services[0]}`}`;
    const row = (c: any) => line(`${c.type} ${c.device} ${c.policy}`, what(c), c.policy, change(c), log(c, { device: c.device, ...(c.type === 'blocked' ? { action: 'blocked', kind: 'outgoing', ...(c.policy !== 'Unnamed rule' && { q: c.policy }) } : { action: 'allowed', kind: 'external' }) }));
    const links = (items: [string, () => void][]) => <span className="links">{items.slice(0, SHOWN).map(([text, go], i) => <button key={i} className="link" onClick={go}>{text}</button>)}{items.length > SHOWN && <span className="soft">and {num(items.length - SHOWN)} more</span>}</span>;
    const group = (label: string, items: [string, () => void][], known = true) => <li key={label}><div>{label}{!known ? <small>needs a full week of recording first</small> : items.length > 0 && links(items)}</div><span>{known ? num(items.length) : <span className="soft">Not yet</span>}</span></li>;
    const { fresh, going } = d, place = (x: any, view: Parameters<Show>[0]) => since(x.first, { action: 'allowed', kind: 'external', ...view });
    const partial = !d.recorded.now ? 'The dashboard recorded only part of this week, so data use can\'t be added up or compared.' : !d.recorded.before ? 'The dashboard recorded only part of the week before, so data use can\'t be compared yet.'
      : !d.uploads.now ? 'Upload figures don\'t cover all of this week, so uploads can\'t be added up or compared.' : !d.uploads.before ? 'Upload figures don\'t cover all of the week before, so uploads can\'t be compared yet.' : null;
    return <>
      <div className="wide row"><div><h2>{title}</h2><p className="soft">Compared with {d.finished ? span(d.earlier, d.earlierLast) : 'the same part of last week'}</p></div>
        <div className="buttons"><button aria-label="Week before" disabled={!d.previous} onClick={() => pick(d.previous)}>‹</button><button aria-pressed={!d.finished} onClick={() => pick(d.current)}>This week so far</button><button aria-label="Week after" disabled={!d.next} onClick={() => pick(d.next)}>›</button></div></div>
      {partial && <p className="notice">{partial}{!d.comparable && ' The week before isn\'t fully in the history either, so blocked connections aren\'t compared.'}</p>}
      {!partial && !d.comparable && <p className="notice">The week before isn't fully in the history, so blocked connections aren't compared.</p>}
      <Card wide title="In short" note={d.facts.length ? undefined : 'Nothing stood out.'}>
        {d.facts.length > 0 && <ul className="facts">{d.facts.map((f: any) => { const [text, go] = sentence(f); return <li key={f.type}><button className="link" onClick={go}>{text}</button></li>; })}</ul>}</Card>
      <div className="tiles">
        {tile('Blocked from outside', num(d.outside.now), d.comparable ? `${num(d.outside.before)} ${versus}` : null)}
        {tile('Blocked from home', num(d.home.now), d.comparable ? `${num(d.home.before)} ${versus}` : null)}
        {tile('Data used', bytes(d.data.now), d.recorded.before ? `${bytes(d.data.before)} ${versus}` : null, d.recorded.now)}
        {tile('Uploaded', bytes(d.up.now), d.uploads.before ? `${bytes(d.up.before)} ${versus}` : null, d.uploads.now)}
      </div>
      {d.outside.sharing > 0 && <p className="wide soft">{num(d.outside.sharing)} more blocked connections from outside look like other people's file-sharing apps, so they aren't counted as attempts to get in.</p>}
      <Card wide title="What changed most" note="Changes of at least double or half, by device. Choose any item on this page to see what's behind it.">
        {d.changes.length ? <ul className="lines">{d.changes.map(row)}</ul> : <Empty>{d.comparable ? 'No device changed much.' : 'Nothing to compare yet.'}</Empty>}</Card>
      <Card wide title="New this week" note={fresh.known ? `Countries, companies and ways in are new if they weren't seen in the 30 days before. File sharing with strangers is left out.${fresh.from ? ` Counted from ${date(fresh.from)}, once the dashboard had watched for a week.` : ''}` : undefined}>
        <ul className="lines" id="new">
          {group('Devices', fresh.devices.map((x: any) => [x.name, () => open(x.device)]))}
          {group('Countries contacted for the first time', fresh.countries.map((x: any) => [`${countryName(x.key)}, by ${x.name}`, place(x, { q: x.site ?? x.ip, device: x.device })]), fresh.known)}
          {group('Companies contacted for the first time', fresh.owners.map((x: any) => [`${x.key} (${x.site})`, place(x, { q: x.key })]), fresh.known)}
          {group('Regular check-ins', fresh.checkins.map((x: any) => [`${x.name} to ${x.dest}`, () => go('checkins')]), fresh.known)}
          {group('Ways in from outside', fresh.ways.map((x: any) => [x.port ? `${x.protocol} port ${x.port}` : x.protocol ?? 'No port', since(x.first, { action: 'allowed', kind: 'incoming', ...(x.port && { q: String(x.port) }) })]), fresh.known)}
        </ul></Card>
      <Card wide title="Still going on" note="Carrying on from before, and not much changed.">
        {going.same.length + going.returning.length + going.peers.length ? <ul className="lines">
          {going.same.map(row)}
          {going.peers.map((p: any) => line(`peers ${p.device}`, `${p.name} swaps data directly with many strangers`, 'File sharing does this, and so do some streaming apps', `${num(p.addresses)} addresses`, log(null, { device: p.device, peers: '1' })))}
          {going.returning.map((r: any) => line(r.ip, `${r.ip} keeps trying to get in`, [r.owner, countryName(r.country), `seen on ${num(r.days)} of ${num(going.days)} days`].filter(Boolean).join(' · '), `${num(r.attempts)} attempts`, () => show({ device: '', attempt: `ip:${r.ip}`, from: String(going.from), at: String(d.end), range: reach(going.from) })))}
        </ul> : <Empty>Nothing carried on from before.</Empty>}</Card>
    </>;
  }}</State>;
}
