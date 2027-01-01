import { dayStart, shiftDay } from './behaviour.ts';
import { learnedAt } from './checkins.ts';
import type { Db } from './db.ts';
import { ownerOf } from './owners.ts';
import { findPeers, PEERS } from './peers.ts';
import { SHARING } from './trends.ts';

// What was different about one week, Monday to Sunday. Only reports: nothing here raises an alert.
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const LOOKBACK = 30; // days before the week that something must be missing from to count as new
const ALLOWED = "f.kind = 'external' AND f.action <> 'blocked'";

export const weekStart = (t: number) => { const day = dayStart(t); return shiftDay(day, -((new Date(day).getDay() + 6) % 7)); };

export interface Change { type: 'blocked' | 'data' | 'up'; device: string; name: string; policy?: string; countries?: string[]; services?: string[]; now: number; before: number }
// A change below these isn't worth mentioning. They also stop "1 to 5" from outranking "500 to 1,000".
const FLOOR = { blocked: 20, data: 500_000_000, up: 50_000_000 };
const weight = (c: Change) => Math.abs(Math.log2((c.now + FLOOR[c.type]) / (c.before + FLOOR[c.type])));
const notable = (type: Change['type'], now: number, before: number) => Math.abs(now - before) >= FLOOR[type] && Math.max(now, before) >= 2 * Math.min(now, before);

interface Blocked { time: number; count: number; device: string; name: string; incoming: number; sharing: number; ip: string; country: string | null; service: string | null; protocol: string | null; port: number | null; kind: string; policy: string | null; risky: number }

export function weekly(db: Db, week: number | null, now: number) {
  const current = weekStart(now), oldest = (db.prepare('SELECT min(time) t FROM flows').get() as any).t as number | null;
  const first = weekStart(oldest ?? now);
  // Opens on the last finished week, unless there wasn't one.
  const start = Math.max(first, Math.min(current, week === null ? shiftDay(current, -7) : weekStart(week)));
  const finished = start < current, end = finished ? shiftDay(start, 7) : now;
  // An unfinished week is compared with the same part of the week before.
  const earlier = shiftDay(start, -7), today = dayStart(now), earlierEnd = finished ? start : shiftDay(today, -7) + (now - today);
  const back = shiftDay(start, -LOOKBACK);
  const all = (sql: string, ...p: (string | number)[]) => db.prepare(sql).all(...p) as any[];

  // The gateway keeps blocked connections for a month but drops most allowed ones after about a day, so those
  // only add up if the dashboard was running. One internet reading is saved a minute, which shows when it was.
  const running = (from: number, to: number) => (db.prepare('SELECT count(*) n FROM wan WHERE time >= ? AND time < ?').get(from, to) as any).n >= (to - from) / MIN * .9 - 10;
  const firstBlocked = all("SELECT f.time FROM flows f WHERE f.action = 'blocked' ORDER BY f.time LIMIT 1")[0]?.time as number | undefined;
  const recorded = { now: running(start, end), before: running(earlier, earlierEnd) };
  const comparable = firstBlocked !== undefined && firstBlocked <= earlier + DAY / 2;

  const outside = { now: 0, before: 0, sharing: 0 }, home = { now: 0, before: 0 };
  const groups = new Map<string, Change & { where: Map<string, number>; what: Map<string, number> }>();
  const seen = new Map<string, { days: Set<number>; attempts: number; country: string | null; last: number }>();
  const risky = new Map<string, { ip: string; attempts: number; devices: Set<string> }>();
  const bump = (m: Map<string, number>, key: string, n: number) => void m.set(key, (m.get(key) ?? 0) + n);
  const rows = all(`SELECT f.time, f.count, f.device, coalesce(d.name, f.device_name) name, f.direction = 'incoming' incoming, ${SHARING} sharing, f.remote_ip ip, f.country, f.service, f.protocol, f.port, f.kind, f.policy,
      (f.threat IS NOT NULL OR f.risk IN ('medium', 'high')) risky
    FROM flows f LEFT JOIN devices d ON d.mac = f.device WHERE f.time >= ? AND f.time < ? AND f.action = 'blocked' ORDER BY f.time`, back, end) as Blocked[];
  for (const r of rows) {
    const when = r.time >= start ? 'now' : r.time >= earlier && r.time < earlierEnd ? 'before' : null;
    if (r.risky && r.kind === 'external' && when === 'now') {
      const x = risky.get(r.ip) ?? { ip: r.ip, attempts: 0, devices: new Set<string>() };
      x.attempts += r.count; x.devices.add(r.device); risky.set(r.ip, x);
    }
    if (r.incoming) {
      if (r.kind !== 'external') continue;
      if (r.sharing) { if (when === 'now') outside.sharing += r.count; continue; }
      if (when) outside[when] += r.count;
      const s = seen.get(r.ip) ?? { days: new Set<number>(), attempts: 0, country: r.country, last: 0 };
      s.days.add(dayStart(r.time)); s.attempts += r.count; s.last = r.time; seen.set(r.ip, s);
      continue;
    }
    if (!when) continue;
    home[when] += r.count;
    const policy = r.policy ?? 'Unnamed rule', key = `${r.device} ${policy}`;
    const g = groups.get(key) ?? { type: 'blocked' as const, device: r.device, name: r.name, policy, now: 0, before: 0, where: new Map(), what: new Map() };
    g[when] += r.count;
    if (r.kind === 'external' && r.country) bump(g.where, r.country, r.count);
    bump(g.what, `${r.service && !/^other$/i.test(r.service) ? r.service : r.protocol ?? 'unknown traffic'}${r.port ? ` (${r.port})` : ''} to ${r.ip}`, r.count);
    groups.set(key, g);
  }
  const top = (m: Map<string, number>) => [...m].sort((a, b) => b[1] - a[1]).map(([k]) => k);
  const blocked = [...groups.values()].map(({ where, what, ...g }): Change => ({ ...g, countries: top(where), services: top(what).slice(0, 2) }));

  const used = all(`SELECT f.device, coalesce(d.name, f.device_name) name, f.time >= ? current, sum(f.bytes) data, sum(f.up) up, sum(CASE WHEN f.up IS NULL THEN f.bytes ELSE 0 END) unsure
    FROM flows f LEFT JOIN devices d ON d.mac = f.device WHERE (f.time >= ? AND f.time < ? OR f.time >= ? AND f.time < ?) AND ${ALLOWED} GROUP BY f.device, current`, start, start, end, earlier, earlierEnd);
  const sum = (current: number, key: string) => used.filter((r) => r.current === current).reduce((n, r) => n + (r[key] ?? 0), 0) as number;
  const data = { now: sum(1, 'data'), before: sum(0, 'data') }, up = { now: sum(1, 'up'), before: sum(0, 'up') };
  // Older records have a total but no separate figure for what was sent.
  const sure = (current: number, total: number) => sum(current, 'unsure') <= total * .01;
  const uploads = { now: recorded.now && sure(1, data.now), before: recorded.before && sure(0, data.before) };
  const perDevice = (type: 'data' | 'up'): Change[] => {
    const m = new Map<string, Change>();
    for (const r of used) { const c = m.get(r.device) ?? { type, device: r.device, name: r.name, now: 0, before: 0 }; c[r.current ? 'now' : 'before'] = r[type] ?? 0; m.set(r.device, c); }
    return [...m.values()];
  };

  const changes = [...comparable ? blocked : [], ...recorded.now && recorded.before ? perDevice('data') : [], ...uploads.now && uploads.before ? perDevice('up') : []]
    .filter((c) => notable(c.type, c.now, c.before)).sort((a, b) => weight(b) - weight(a)).slice(0, 8);

  // Places only count as new once the dashboard has watched for a week, or nearly all of them would.
  const learned = learnedAt(db), newFrom = Math.max(start, learned), known = newFrom < end;
  const fresh = { countries: [] as any[], owners: [] as any[], ways: [] as any[] };
  if (known) {
    const countries = new Map<string, any>(), owners = new Map<string, any>();
    const keep = (m: Map<string, any>, key: string | null, r: any) => { const old = key && m.get(key); if (key && (!old || r.first < old.first)) m.set(key, { key, first: r.first, ip: r.ip, site: r.site, device: r.device, name: r.name }); };
    // File sharing reaches strangers' home connections all over the world, which would bury everything else. It has its own line.
    // With min(), the other columns come from the earliest connection.
    for (const r of all(`SELECT f.remote_ip ip, f.country, coalesce(f.site, n.site) site, f.device, coalesce(d.name, f.device_name) name, min(f.time) first FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN devices d ON d.mac = f.device
        WHERE f.time >= ? AND f.time < ? AND ${ALLOWED} AND f.direction <> 'incoming' AND NOT coalesce(${PEERS}, 0) GROUP BY f.remote_ip`, back, end)) {
      keep(countries, r.country, r);
      keep(owners, ownerOf(r.ip), r);
    }
    const isNew = (x: any) => x.first >= newFrom, latest = (a: any, b: any) => b.first - a.first;
    fresh.countries = [...countries.values()].filter(isNew).sort(latest);
    // Without a name, the owner is usually just a hosting company or an internet provider.
    fresh.owners = [...owners.values()].filter((x) => isNew(x) && x.site).sort(latest);
    fresh.ways = all(`SELECT f.protocol, f.port, min(f.time) first FROM flows f WHERE f.time >= ? AND f.time < ? AND ${ALLOWED} AND f.direction = 'incoming' GROUP BY f.protocol, f.port HAVING first >= ?`, back, end, newFrom).sort(latest);
  }
  const devices = all('SELECT mac device, name, first_seen first FROM devices WHERE first_seen >= ? AND first_seen < ? ORDER BY first_seen', start, end);
  const checkins = known ? all('SELECT c.device, coalesce(d.name, c.device) name, c.dest, c.first FROM checkins c LEFT JOIN devices d ON d.mac = c.device WHERE c.new = 1 AND c.first >= ? AND c.first < ? ORDER BY c.first', newFrom, end) : [];

  // Anything already listed as a big change isn't repeated as carrying on.
  const same = comparable ? blocked.filter((c) => Math.min(c.now, c.before) >= FLOOR.blocked && !notable('blocked', c.now, c.before)).sort((a, b) => b.now - a.now).slice(0, 5) : [];
  const returning = [...seen].map(([ip, s]) => ({ ip, owner: ownerOf(ip), country: s.country, days: s.days.size, attempts: s.attempts, last: s.last }))
    .filter((s) => s.days >= 10 && s.last >= start).sort((a, b) => b.days - a.days || b.attempts - a.attempts).slice(0, 3);
  const before = new Set(findPeers(db, earlier, start - 1).map((p) => p.device));
  const peers = findPeers(db, start, end - 1).filter((p) => before.has(p.device)).map(({ device, name, addresses }) => ({ device, name, addresses }));

  const allowed = all(`SELECT f.remote_ip ip, sum(f.count) attempts, count(DISTINCT f.device) devices FROM flows f
    WHERE f.time >= ? AND f.time < ? AND ${ALLOWED} AND (f.threat IS NOT NULL OR f.risk IN ('medium', 'high')) GROUP BY f.remote_ip ORDER BY attempts DESC`, start, end);
  const stopped = [...risky.values()].map((r) => ({ ...r, devices: r.devices.size })).sort((a, b) => b.devices - a.devices || b.attempts - a.attempts);
  const facts = [
    ...allowed.length ? [{ type: 'through', ...allowed[0], others: allowed.length - 1 }] : [],
    ...comparable && notable('blocked', home.now, home.before) ? [{ type: 'home', ...home }] : [],
    ...comparable && notable('blocked', outside.now, outside.before) ? [{ type: 'outside', now: outside.now, before: outside.before }] : [],
    ...stopped.length ? [{ type: 'stopped', ...stopped[0]!, others: stopped.length - 1 }] : [],
    ...recorded.now && recorded.before && notable('data', data.now, data.before) ? [{ type: 'data', ...data }] : [],
    ...uploads.now && uploads.before && notable('up', up.now, up.before) ? [{ type: 'up', ...up }] : [],
    ...devices.length ? [{ type: 'devices', n: devices.length, device: devices.length === 1 ? devices[0].device : null }] : [],
    ...fresh.countries.length ? [{ type: 'countries', keys: fresh.countries.map((c) => c.key) }] : [],
  ].slice(0, 6);

  return {
    start, end, last: shiftDay(start, 6), earlier, earlierEnd, earlierLast: shiftDay(start, -1), finished, current, zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    previous: start > first ? earlier : null, next: finished ? shiftDay(start, 7) : null,
    comparable, recorded, uploads, outside, home, data, up, facts, changes,
    fresh: { known, from: known && newFrom > start ? newFrom : null, learned: Number.isFinite(learned) ? learned : null, devices, checkins, ...fresh },
    going: { same, returning, peers, from: back, days: LOOKBACK + Math.round((dayStart(end - 1) - start) / DAY) + 1 },
  };
}
