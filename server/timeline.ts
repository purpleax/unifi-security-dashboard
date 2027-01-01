import { portName, shiftDay } from './behaviour.ts';
import type { Db } from './db.ts';
import { ownerOf } from './owners.ts';
import { listedOn } from './threatlists.ts';

// Everything recorded around one event, in order. It says what was close by in time, never what caused what.
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
// The gateway stores a long connection under the time it ended, in pieces of up to about two hours.
const LONGEST = 3 * HOUR;
export const SPANS = [5, 15, 60];
// Needs ip_names joined as n. Unnamed addresses are grouped by who runs them.
export const PLACE = 'coalesce(f.site, n.site, ip_owner(f.remote_ip), f.remote_ip)';
const START = 'f.time - coalesce(f.duration, 0)';
const SELECT = `SELECT f.id, f.time, ${START} start, f.count, f.kind, f.direction = 'incoming' incoming, f.action = 'blocked' blocked, f.protocol, f.port, f.device, coalesce(d.name, f.device_name) name,
    f.remote_ip ip, coalesce(f.site, n.site) site, coalesce(f.domain, n.domain) domain, f.domain own, f.remote_name, f.country, f.bytes, f.up, f.policy, f.threat, ${PLACE} place
  FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN devices d ON d.mac = f.device`;

export interface Event { flow?: string | null; alert?: string | null; device?: string | null; ip?: string | null; at?: number; day?: number; key?: string | null }

// The connection an item elsewhere is about. Its time may be when the connection started or when it ended.
function connectionAt(db: Db, at: number, device: string | null, ip: string | null) {
  return db.prepare(`${SELECT} WHERE f.time >= ? AND f.time <= ? AND (f.time = ? OR ${START} = ?)${device ? ' AND f.device = ?' : ''}${ip ? ' AND f.remote_ip = ?' : ''}
    ORDER BY f.threat IS NOT NULL DESC, listed(f.remote_ip, f.domain) IS NOT NULL DESC, f.action = 'blocked' DESC, f.kind = 'external' DESC LIMIT 1`).get(at, at + LONGEST, at, at, ...(device ? [device] : []), ...(ip ? [ip] : [])) as any;
}

// An unusual day is a whole day, so go to the moment that made it unusual.
function momentOf(db: Db, device: string, day: number, key: string) {
  const rows = db.prepare(`${SELECT} WHERE f.device = ? AND f.time >= ? AND f.time < ? AND f.kind = 'external' AND f.direction <> 'incoming' ORDER BY f.time`).all(device, day, shiftDay(day, 1)) as any[];
  const kind = key.split(':')[0], value = key.slice(key.indexOf(':') + 1), allowed = rows.filter((r) => !r.blocked);
  const hour = (r: any) => new Date(r.time).getHours();
  if (kind === 'country') return allowed.find((r) => r.country === value);
  if (kind === 'port') return allowed.find((r) => r.port && portName(r.protocol, r.port) === value);
  if (kind === 'hour') return allowed.find((r) => hour(r) === Number(value));
  if (kind === 'up') return allowed.reduce((a, b) => !a || (b.up ?? 0) > (a.up ?? 0) ? b : a, undefined);
  const list = kind === 'blocked' ? rows.filter((r) => r.blocked) : allowed, busy = Array(24).fill(0);
  for (const r of list) busy[hour(r)] += r.count;
  const top = busy.indexOf(Math.max(...busy));
  return list.find((r) => hour(r) === top);
}

export function timeline(db: Db, event: Event, minutes: number, home: boolean, now: number) {
  const alert = event.alert ? db.prepare('SELECT id, time, kind, title, detail, device FROM alerts WHERE id = ?').get(event.alert) as any : null;
  if (event.alert && !alert) return null;
  const device = alert ? alert.device as string | null : event.device || null, at = alert?.time ?? event.at;
  const flow = event.flow ? db.prepare(`${SELECT} WHERE f.id = ?`).get(event.flow) as any
    : event.day && device && event.key ? momentOf(db, device, event.day, event.key)
      // A new device or an internet problem isn't about any one connection.
      : at && !(alert && ['device', 'internet', 'security'].includes(alert.kind)) ? connectionAt(db, at, device, event.ip || null) : null;
  if (!flow && !at) return null;
  const when = (flow?.start ?? at) as number, who = (flow?.device ?? device) as string | null;
  const whole = home || !who, from = when - minutes * MIN, to = when + minutes * MIN;
  const name = flow?.name ?? (who ? (db.prepare('SELECT name FROM devices WHERE mac = ?').get(who) as any)?.name ?? who : null);

  // Counts a connection as being here if it was open at any time in the period.
  const flows = db.prepare(`${SELECT} WHERE f.time >= ? AND f.time <= ? AND ${START} <= ?${whole ? '' : ' AND f.device = ?'} ORDER BY start, f.time`).all(from, to + LONGEST, to, ...(whole ? [] : [who!])) as any[];
  // Visits from before the dashboard was running are mostly missing, so only a week of its own recording can say what is new.
  const recording = ((db.prepare('SELECT min(time) t FROM wan').get() as any).t ?? now) as number;
  const firstSeen = db.prepare('SELECT first FROM contacts WHERE device = ? AND dest = ?');
  // A long connection is first noted while it is still open.
  const isFirst = (r: any) => { const first = (firstSeen.get(r.device, r.site) as any)?.first; return first >= r.start && first <= r.time; };
  const groups = new Map<string, any>();
  for (const r of flows) {
    if (r.id === flow?.id) continue;
    const key = [r.device, r.place, r.blocked, r.incoming, r.kind, r.start > when].join('\n');
    let g = groups.get(key);
    if (!g) groups.set(key, g = { type: 'flow', id: r.id, t: r.start, end: r.time, last: r.time, first: r.time, after: r.start > when, device: r.device, name: r.name, place: r.place, kind: r.kind, incoming: Boolean(r.incoming), blocked: Boolean(r.blocked), site: r.site, owner: ownerOf(r.ip),
      country: r.country, policy: r.policy, bytes: 0, rows: 0, count: 0, ips: new Set(), ports: new Set(), names: new Set(), listed: null, fresh: false });
    g.end = Math.max(g.end, r.time); g.first = Math.min(g.first, r.time); g.bytes += r.bytes ?? 0; g.rows++; g.count += r.count;
    g.ips.add(r.ip); if (r.port) g.ports.add(r.port);
    if (r.domain ?? r.remote_name) g.names.add(r.domain ?? r.remote_name);
    g.listed ??= listedOn(r.ip, r.own);
    // Only names: services hand out new addresses all day.
    if (r.site && !r.incoming && !r.blocked && r.kind === 'external' && r.time > recording + 7 * DAY && isFirst(r)) g.fresh = true;
  }
  const rows: any[] = [...groups.values()].map(({ ips, ports, names, ...g }) => {
    const related = Boolean(flow && g.kind === 'external' && flow.kind === 'external' && (ips.has(flow.ip) || g.site && g.site === flow.site));
    const notable = g.blocked || g.fresh || related || (g.listed && g.listed !== 'IPsum') || (g.incoming && g.kind === 'external');
    return { ...g, label: names.size === 1 ? [...names][0] : g.site ?? (ips.size === 1 ? [...ips][0] : g.place), addresses: ips.size, ports: [...ports].sort((a: any, b: any) => a - b).slice(0, 5),
      minor: whole ? !notable : g.kind !== 'external' && !g.blocked };
  });
  // Threats and listed addresses are already in the list as connections.
  for (const a of db.prepare(`SELECT id, time t, kind, severity, title, detail, device FROM alerts WHERE time >= ? AND time <= ? AND kind NOT IN ('threat', 'listed')`).all(from, to) as any[]) {
    if (a.id !== alert?.id && (whole || !a.device || a.device === who)) rows.push({ type: 'alert', ...a, minor: false });
  }
  for (const a of db.prepare(`SELECT a.device, coalesce(d.name, a.device) name, a.left_at, a.returned FROM absences a LEFT JOIN devices d ON d.mac = a.device
      WHERE ((a.left_at BETWEEN ? AND ?) OR (a.returned BETWEEN ? AND ?))${whole ? '' : ' AND a.device = ?'}`).all(from, to, from, to, ...(whole ? [] : [who!])) as any[]) {
    if (a.left_at >= from && a.left_at <= to) rows.push({ type: 'left', id: `left ${a.device} ${a.left_at}`, t: a.left_at, device: a.device, name: a.name, minor: false });
    if (a.returned >= from && a.returned <= to) rows.push({ type: 'returned', id: `returned ${a.device} ${a.returned}`, t: a.returned, device: a.device, name: a.name, minor: false });
  }
  rows.sort((a, b) => a.t - b.t);

  const facts: any[] = [];
  if (flow?.kind === 'external') {
    const owner = ownerOf(flow.ip);
    const before = flows.filter((r) => r.id !== flow.id && r.device === flow.device && r.kind === 'external' && !r.blocked && !r.incoming && r.start <= when && when - r.start <= MIN).reverse();
    const same = owner ? before.find((r) => ownerOf(r.ip) === owner) : undefined, near = same ?? before.find((r) => when - r.start <= 10_000);
    if (near) facts.push({ type: 'before', label: near.domain ?? near.ip, owner: same ? owner : null, seconds: Math.round((when - near.start) / 1000), flow: near.id, device: near.device, time: near.time });
    const use = (cond: string) => db.prepare(`SELECT count(DISTINCT f.device) devices, coalesce(sum(f.count), 0) n, min(f.time) first, max(f.time) last FROM flows f WHERE f.remote_ip = ? AND ${cond}`).get(flow.ip) as any;
    const blocked = use("f.action = 'blocked'"), allowed = use("f.action <> 'blocked'");
    if (blocked.n > (flow.blocked ? flow.count : 0)) facts.push({ type: 'blocked', ip: flow.ip, ...blocked });
    else if (flow.blocked) facts.push({ type: 'once', ip: flow.ip });
    if (flow.blocked) facts.push(allowed.n ? { type: 'allowed', ip: flow.ip, ...allowed } : { type: 'never' });
    else {
      if (flow.site && !flow.incoming && flow.time > recording + 7 * DAY && isFirst(flow)) facts.push({ type: 'first', site: flow.site });
      if (allowed.devices > 1) facts.push({ type: 'allowed', ip: flow.ip, ...allowed });
    }
    const list = listedOn(flow.ip, flow.own);
    if (list) facts.unshift({ type: 'listed', list });
  }
  const others = rows.filter((r) => r.blocked && r.place !== flow?.place && (!who || r.device === who)).reduce((n, r) => n + r.count, 0);
  if (others) facts.push({ type: 'others', n: others });

  // The gateway drops most allowed connections after about a day, so the dashboard had to be running by then.
  const detailed = Boolean(db.prepare('SELECT 1 FROM wan WHERE time >= ? AND time <= ? LIMIT 1').get(when, to + 20 * HOUR)) || now - when < 20 * HOUR;
  const until = Number((db.prepare("SELECT value FROM meta WHERE key = 'flows_until'").get() as any)?.value ?? now);
  return {
    at: when, from, to, home: whole, device: who, name, detailed, unfinished: until < to,
    event: { title: alert?.title ?? null, flow: flow ? { id: flow.id, time: flow.time, device: flow.device, name: flow.name, ip: flow.ip, domain: flow.domain, owner: ownerOf(flow.ip), country: flow.country, port: flow.port, protocol: flow.protocol, kind: flow.kind, incoming: Boolean(flow.incoming), blocked: Boolean(flow.blocked), policy: flow.policy, count: flow.count, bytes: flow.bytes } : null, detail: alert?.detail ?? null },
    facts: facts.slice(0, 5), rows,
  };
}
