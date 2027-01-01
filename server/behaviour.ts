// Learns what each device normally does and points out days that differ.
// Everything works on whole local days, so a replay over history and the live
// check give the same answer. Each signal explains itself; nothing is a black box.
import { absences, watching } from './away.ts';
import countryData from './countries.json' with { type: 'json' };
import { getMeta, setMeta, type Db } from './db.ts';

export const LEARN_DAYS = 14;
const BASELINE_DAYS = 30, VOLUME_DAYS = 7, HOUR = 3_600_000, DAY = 24 * HOUR;
const countries = countryData as unknown as Record<string, [string]>;

export interface DeviceDay {
  sites: Set<string>; countries: Map<string, string>; ports: Map<string, string>;
  hours: number[]; connections: number; up: number; blocked: number;
}
export interface Day { start: number; watched: boolean; uploads: boolean; devices: Map<string, DeviceDay> }
export interface Signal { key: string; value: number; weight: number; text: string; expected?: boolean }
export interface Limit { usual: number; limit: number; days: number }
export interface Assessment {
  device: string; day: number; learning: number; steady: boolean; signals: Signal[]; score: number;
  limits: Partial<Record<Volume, Limit>>;
}
export type Volume = 'up' | 'connections' | 'destinations' | 'blocked';

// Services that rarely have a good reason to leave a home network.
const RISKY: Record<string, string> = {
  'TCP/21': 'FTP', 'TCP/22': 'SSH', 'TCP/23': 'Telnet', 'TCP/25': 'direct email sending', 'TCP/135': 'Windows RPC', 'TCP/139': 'Windows file sharing',
  'TCP/445': 'Windows file sharing', 'TCP/1433': 'SQL Server', 'TCP/2323': 'Telnet', 'TCP/3306': 'MySQL', 'TCP/3389': 'remote desktop',
  'TCP/5555': 'Android debugging', 'TCP/5900': 'VNC', 'TCP/6667': 'IRC',
};
// Web, time and other everyday traffic says nothing about a device by itself.
const ORDINARY = new Set(['TCP/80', 'TCP/443', 'UDP/443', 'UDP/123']);
const NAMED_UDP = new Set([1194, 1900, 3478, 4500, 5060, 5353, 51820]);
// Calls, games, VPNs and file sharing pick ports at random, so those count as one.
export const portName = (protocol: string, port: number) =>
  `${protocol}/${port >= 10_000 && port !== 51820 || protocol === 'UDP' && port >= 1024 && !NAMED_UDP.has(port) ? 'high port' : port}`;
// Below these, a jump isn't worth mentioning however unusual it is.
const FLOOR: Record<Volume, number> = { up: 50_000_000, connections: 300, destinations: 15, blocked: 20 };

const emptyDay = (): DeviceDay => ({ sites: new Set(), countries: new Map(), ports: new Map(), hours: Array(24).fill(0), connections: 0, up: 0, blocked: 0 });
export const dayStart = (t: number) => { const d = new Date(t); return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime(); };
export const shiftDay = (start: number, by: number) => { const d = new Date(start); return new Date(d.getFullYear(), d.getMonth(), d.getDate() + by).getTime(); };

const median = (v: number[]) => { const s = v.toSorted((a, b) => a - b), m = s.length >> 1; return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2; };
export function limitFor(kind: Volume, values: number[]): Limit | undefined {
  if (values.length < VOLUME_DAYS) return;
  const usual = median(values), spread = 1.4826 * median(values.map((v) => Math.abs(v - usual)));
  return { usual, limit: Math.max(FLOOR[kind], 3 * usual, usual + 4 * spread), days: values.length };
}
const volumeOf = (d: DeviceDay | undefined, kind: Volume) => !d ? 0 : kind === 'destinations' ? d.sites.size : d[kind];
const size = (n: number) => n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : `${Math.round(n / 1e6)} MB`;
const times = (value: number, usual: number) => usual > 0 && value / usual < 1000 ? `about ${Math.round(value / usual)} times its usual` : 'far above its usual';

// Share of recent days on which something first appeared. A device that does new
// things most days (a torrent client, say) can't be judged on novelty.
function noveltyRate(past: (DeviceDay | undefined)[], items: (d: DeviceDay) => Iterable<string>) {
  const seen = new Set<string>();
  let judged = 0, novel = 0, active = 0;
  for (const d of past) {
    if (!d) continue;
    const fresh = [...items(d)].filter((i) => !seen.has(i));
    if (++active > 3) { judged++; if (fresh.length) novel++; }
    fresh.forEach((i) => seen.add(i));
  }
  return { seen, rate: judged ? novel / judged : 0 };
}

export function assess(device: string, past: Day[], today: Day, common: Map<string, number>, learnDays = LEARN_DAYS): Assessment {
  const now = today.devices.get(device) ?? emptyDay();
  const firstActive = past.findIndex((d) => d.devices.has(device));
  const known = firstActive < 0 ? [] : past.slice(firstActive);
  const watched = known.filter((d) => d.watched), days = known.map((d) => d.devices.get(device));
  const active = days.filter((d) => d !== undefined).length;
  const sites = noveltyRate(days, (d) => d.sites), nations = noveltyRate(days, (d) => d.countries.keys()), ports = noveltyRate(days, (d) => d.ports.keys());
  const steady = sites.seen.size <= 15 && sites.rate <= .25;
  const limits: Assessment['limits'] = {};
  for (const kind of ['up', 'connections', 'destinations', 'blocked'] as const) {
    const from = kind === 'up' ? watched.filter((d) => d.uploads) : watched;
    const limit = limitFor(kind, from.map((d) => volumeOf(d.devices.get(device), kind)));
    if (limit) limits[kind] = limit;
  }
  const out: Assessment = { device, day: today.start, learning: Math.max(0, learnDays - watched.length), steady, signals: [], score: 0, limits };
  if (out.learning || active < 3) return out;
  const add = (key: string, value: number, weight: number, text: string) => out.signals.push({ key, value, weight, text });

  const novelty = (key: string) => (steady ? 2 : 1) - ((common.get(key) ?? 0) >= 3 ? 1 : 0);
  if (nations.rate <= .2) for (const [code, example] of now.countries) {
    if (nations.seen.has(code)) continue;
    // A country the rest of the household uses is usually just another data centre, and likewise for ports.
    const weight = novelty(`country:${code}`);
    if (weight) add(`country:${code}`, 1, weight, `first contact with ${countries[code]?.[0] ?? code} (${example})`);
  }
  for (const [port, example] of now.ports) {
    if (ports.seen.has(port)) continue;
    if (RISKY[port]) add(`port:${port}`, 1, 3, `first use of ${RISKY[port]} (${port}) to ${example}`);
    else if (ports.rate <= .2 && !ORDINARY.has(port) && novelty(`port:${port}`)) add(`port:${port}`, 1, novelty(`port:${port}`), `first use of ${port} to ${example}`);
  }
  const over = (kind: Volume, weight: number, text: (v: number, l: Limit) => string) => {
    const value = volumeOf(now, kind), limit = limits[kind];
    if (limit && value > limit.limit) add(kind, value, weight, text(value, limit));
  };
  over('up', 2, (v, l) => `sent ${size(v)}, ${times(v, l.usual)}`);
  over('connections', 1, (v, l) => `made ${v.toLocaleString('en')} connections, ${times(v, l.usual)}`);
  over('destinations', 1, (v, l) => `contacted ${v} destinations, ${times(v, l.usual)}`);
  over('blocked', 2, (v, l) => `had ${v} connections blocked, ${times(v, l.usual)}`);

  if (watched.length >= VOLUME_DAYS) {
    const used = Array(24).fill(false);
    for (const d of days) d?.hours.forEach((n, h) => { if (n) used[h] = used[(h + 1) % 24] = used[(h + 23) % 24] = true; });
    const odd = now.hours.flatMap((n, h) => n >= 10 && !used[h] ? [h] : []);
    if (odd.length && used.filter((u) => !u).length >= 6) {
      add(`hour:${odd[0]}`, 1, 1, `was busy around ${String(odd[0]).padStart(2, '0')}:00, when it is normally silent`);
    }
  }
  out.score = scoreOf(out.signals);
  return out;
}
// Several new ports or countries at once count a little more than one, not many times more.
export function scoreOf(signals: Signal[]) {
  const groups = new Map<string, number[]>();
  for (const s of signals) if (!s.expected) { const k = s.key.split(':')[0]!; groups.set(k, [...groups.get(k) ?? [], s.weight]); }
  return [...groups.values()].reduce((n, w) => n + Math.max(...w) + (w.length > 2 ? 1 : 0), 0);
}
export const ALERT_AT = 2;
export const severityOf = (score: number) => score >= 4 ? 'critical' : 'warning';

// Finished days don't change, so each is summarised once and kept.
const caches = new WeakMap<Db, Map<number, Day>>();
export const forgetDays = (db: Db) => void caches.delete(db);
export function loadDay(db: Db, start: number, now: number): Day {
  const cache = caches.get(db) ?? new Map<number, Day>();
  caches.set(db, cache);
  const kept = cache.get(start);
  if (kept) return kept;
  const end = shiftDay(start, 1), devices = new Map<string, DeviceDay>();
  const rows = db.prepare(`SELECT f.device, f.time, f.count, f.action, f.country, f.port, f.protocol, f.up, f.remote_ip ip, coalesce(f.site, n.site) site
    FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip
    WHERE f.time >= ? AND f.time < ? AND f.kind = 'external' AND f.direction <> 'incoming' AND f.device <> 'gateway'`).iterate(start, end) as Iterable<any>;
  for (const r of rows) {
    let d = devices.get(r.device);
    if (!d) devices.set(r.device, d = emptyDay());
    if (r.action === 'blocked') { d.blocked += r.count; continue; }
    const place = r.site ?? r.ip;
    // Content networks hand out neighbouring addresses, so unnamed ones count by block.
    d.sites.add(r.site ?? (r.ip.includes(':') ? `${r.ip.split(':').slice(0, 3).join(':')}::` : `${r.ip.split('.').slice(0, 2).join('.')}.x.x`));
    if (r.country && !d.countries.has(r.country)) d.countries.set(r.country, place);
    if (r.port) {
      const port = portName(r.protocol, r.port);
      if (!d.ports.has(port)) d.ports.set(port, place);
    }
    d.hours[new Date(r.time).getHours()]! += r.count;
    d.connections += r.count;
    d.up += r.up ?? 0;
  }
  // One internet reading is saved a minute, so they show how long the dashboard was running.
  const minutes = (db.prepare('SELECT count(*) n FROM wan WHERE time >= ? AND time < ?').get(start, end) as any).n;
  const day = { start, watched: minutes >= 1150, uploads: start >= Number(getMeta(db, 'uploads_since') ?? Infinity), devices };
  if (end + 6 * HOUR < now) cache.set(start, day);
  for (const k of cache.keys()) if (k < now - 100 * DAY) cache.delete(k);
  return day;
}

const pastDays = (db: Db, start: number, now: number, from = BASELINE_DAYS, to = 1) =>
  Array.from({ length: from - to + 1 }, (_, i) => loadDay(db, shiftDay(start, i - from), now));

// How many devices used each country and port.
function household(past: Day[]) {
  const users = new Map<string, Set<string>>();
  for (const d of past) for (const [device, x] of d.devices) {
    for (const k of [...[...x.countries.keys()].map((c) => `country:${c}`), ...[...x.ports.keys()].map((p) => `port:${p}`)]) users.set(k, (users.get(k) ?? new Set()).add(device));
  }
  return new Map([...users].map(([c, s]) => [c, s.size]));
}
function markExpected(db: Db, list: Assessment[]) {
  const agreed = new Map((db.prepare('SELECT device, key, value FROM expected').all() as any[]).map((e) => [`${e.device} ${e.key}`, e.value as number]));
  for (const a of list) {
    for (const s of a.signals) {
      const value = agreed.get(`${a.device} ${s.key}`);
      // An agreed amount covers up to twice as much, so something far bigger still shows.
      if (value !== undefined && s.value <= value * 2) s.expected = true;
    }
    a.score = scoreOf(a.signals);
  }
  return list;
}
export function assessDay(db: Db, start: number, now: number, learnDays = LEARN_DAYS, only?: string): Assessment[] {
  const today = loadDay(db, start, now), past = pastDays(db, start, now), common = household(past);
  return markExpected(db, (only ? [only] : [...today.devices.keys()]).map((d) => assess(d, past, today, common, learnDays)));
}

// What the rules would have said about each of the last days, without raising anything.
export function replay(db: Db, now: number, days = 30, learnDays = LEARN_DAYS) {
  const today = dayStart(now), out: Assessment[] = [];
  let judged = 0;
  for (let i = days - 1; i >= 0; i--) {
    const list = assessDay(db, shiftDay(today, -i), now, learnDays);
    judged += list.filter((a) => !a.learning).length;
    out.push(...list.filter((a) => a.signals.length));
  }
  return { judged, found: out.reverse() };
}

export function checkBehaviour(db: Db, now = Date.now()) {
  if (getMeta(db, 'behaviour_alerts') !== '1') return;
  const today = dayStart(now);
  const days = now - today < 2 * HOUR ? [shiftDay(today, -1), today] : [today];
  // One alert per device and day. It comes back if something new is added after being dismissed.
  const save = db.prepare(`INSERT INTO alerts (id, time, kind, severity, title, detail, device, signals) VALUES (?, ?, 'behaviour', ?, ?, ?, ?, ?)
    ON CONFLICT (id) DO UPDATE SET time = excluded.time, severity = excluded.severity, title = excluded.title, detail = excluded.detail, signals = excluded.signals, dismissed = 0`);
  for (const start of days) for (const a of assessDay(db, start, now)) {
    if (a.score < ALERT_AT) continue;
    const signals = a.signals.filter((s) => !s.expected), id = `behaviour:${a.device}:${start}`;
    const before = db.prepare('SELECT signals FROM alerts WHERE id = ?').get(id) as any;
    const old = new Set((JSON.parse(before?.signals ?? '[]') as Signal[]).map((s) => s.key));
    if (before && signals.every((s) => old.has(s.key))) continue;
    save.run(id, now, severityOf(a.score), `Unusual for ${nameOf(db, a.device)}`, sentence(signals), a.device, JSON.stringify(signals));
  }
}
export const nameOf = (db: Db, device: string): string =>
  (db.prepare('SELECT name FROM devices WHERE mac = ?').get(device) as any)?.name
  ?? (db.prepare('SELECT device_name FROM flows WHERE device = ? ORDER BY time DESC LIMIT 1').get(device) as any)?.device_name ?? device;
export function sentence(signals: Signal[]) {
  const parts = signals.toSorted((a, b) => b.weight - a.weight).map((s) => s.text), extra = parts.length - 5;
  const text = parts.slice(0, 5).join('; ') + (extra > 0 ? `; and ${extra} more` : '');
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export const setAlerts = (db: Db, on: boolean) => setMeta(db, 'behaviour_alerts', on ? 1 : 0);
export function expect(db: Db, device: string, key: string, value: number, now = Date.now()) {
  db.prepare('INSERT INTO expected VALUES (?, ?, ?, ?) ON CONFLICT (device, key) DO UPDATE SET value = max(value, excluded.value), added = excluded.added').run(device, key, value, now);
}
export const unexpect = (db: Db, device: string, key: string) => void db.prepare('DELETE FROM expected WHERE device = ? AND key = ?').run(device, key);
export const validKey = (key: string) => /^(up|peers|connections|destinations|blocked|hour:\d{1,2}|country:[A-Z]{2}|port:[\w .\/-]{1,40}|dns:[\w .:-]{1,60}|checkin:[\w.:-]{1,253}|scan:port:\d{1,5}|scan:host:[\da-fA-F.:]{2,45})$/.test(key);

function overview(db: Db, now: number) {
  const today = dayStart(now), watched = pastDays(db, today, now).filter((d) => d.watched).length;
  // Until there's enough history, preview with a shorter learning period and say so.
  const learnDays = watched >= LEARN_DAYS + 3 ? LEARN_DAYS : Math.max(2, Math.min(LEARN_DAYS, Math.floor(watched / 2)));
  const { judged, found } = replay(db, now, 30, learnDays);
  const names = new Map<string, string>();
  const name = (d: string) => names.get(d) ?? names.set(d, nameOf(db, d)).get(d)!;
  return {
    enabled: getMeta(db, 'behaviour_alerts') === '1', watched, needed: LEARN_DAYS, learnDays, judged, zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    found: found.map((a) => ({ ...a, name: name(a.device), alert: a.score >= ALERT_AT, severity: severityOf(a.score) })),
    expected: (db.prepare('SELECT * FROM expected ORDER BY added DESC').all() as any[]).map((e) => ({ ...e, name: name(e.device) })),
  };
}
const results = new WeakMap<Db, { at: number; value: ReturnType<typeof overview> }>();
export const changed = (db: Db) => void results.delete(db);
export function behaviour(db: Db, now: number) {
  const kept = results.get(db);
  if (kept && Math.abs(now - kept.at) < 5 * 60_000) return kept.value;
  const value = overview(db, now);
  results.set(db, { at: now, value });
  return value;
}

export function profile(db: Db, device: string, now: number) {
  const start = dayStart(now), past = pastDays(db, start, now), today = loadDay(db, start, now);
  const [a] = assessDay(db, start, now, LEARN_DAYS, device);
  const older = pastDays(db, start, now, 60, 31).filter((d) => d.watched), recent = past.filter((d) => d.watched);
  const tally = (pick: (d: DeviceDay) => Iterable<string>) => {
    const m = new Map<string, number>();
    for (const d of past) { const x = d.devices.get(device); if (x) for (const i of pick(x)) m.set(i, (m.get(i) ?? 0) + 1); }
    return [...m].map(([label, days]) => ({ label, days })).sort((x, y) => y.days - x.days);
  };
  const hours = Array(24).fill(0) as number[];
  for (const d of past) d.devices.get(device)?.hours.forEach((n, h) => { hours[h]! += n; });
  const now24 = today.devices.get(device) ?? emptyDay();
  const usual = (days: Day[], kind: Volume) => days.length >= VOLUME_DAYS ? median(days.map((d) => volumeOf(d.devices.get(device), kind))) : null;
  return {
    device: db.prepare('SELECT mac id, name, ip, network, vendor, first_seen, last_seen, online FROM devices WHERE mac = ?').get(device) ?? { id: device, name: nameOf(db, device) },
    learning: a!.learning, needed: LEARN_DAYS, steady: a!.steady, signals: a!.signals, limits: a!.limits, zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    today: { up: now24.up, connections: now24.connections, destinations: now24.sites.size, blocked: now24.blocked, hours: now24.hours, countries: [...now24.countries.keys()], ports: [...now24.ports.keys()], sites: [...now24.sites] },
    // Compared with a month earlier, so slow growth doesn't quietly become normal.
    earlier: Object.fromEntries((['up', 'connections', 'destinations', 'blocked'] as const).map((k) => {
      const days = k === 'up' ? older.filter((d) => d.uploads) : older;
      return [k, { before: usual(days, k), recent: usual(k === 'up' ? recent.filter((d) => d.uploads) : recent, k) }];
    })),
    countries: tally((d) => d.countries.keys()), ports: tally((d) => d.ports.keys()), sites: tally((d) => d.sites).slice(0, 40), hours,
    days: [...past, today].map((d) => { const x = d.devices.get(device); return { t: d.start, watched: d.watched, uploads: d.uploads, up: x?.up ?? 0, connections: x?.connections ?? 0, blocked: x?.blocked ?? 0 }; }),
    alerts: db.prepare('SELECT id, time, kind, severity, title, detail, dismissed FROM alerts WHERE device = ? ORDER BY time DESC LIMIT 20').all(device),
    watching: watching(db, device), absences: absences(db, device), awaySince: Number(getMeta(db, 'away_since') ?? 0),
    expected: db.prepare('SELECT key, value, added FROM expected WHERE device = ? ORDER BY added DESC').all(device),
  };
}
