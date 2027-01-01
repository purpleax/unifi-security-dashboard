import { dayStart, shiftDay } from './behaviour.ts';
import type { Db } from './db.ts';
import { ownerOf } from './owners.ts';
import { TARGETS } from './scans.ts';

// How blocked attempts from outside change over time. Only reports: nothing here raises an alert.
const HOUR = 3_600_000, DAY = 24 * HOUR;
const ATTEMPT = "f.kind = 'external' AND f.direction = 'incoming' AND f.action = 'blocked'";

// Other people's file-sharing apps answer on high UDP ports long after a download ends. Counted as
// attacks they would look like a surge. These high UDP ports are ones attackers do look for.
const PROBED = [1194, 1434, 1701, 1900, 3283, 3389, 3702, 4500, 5060, 5061, 5351, 5353, 5683, 10001, 11211, 17185, 27015, 27960, 37810, 47808];
export const SHARING = `(coalesce(f.protocol, '') = 'UDP' AND coalesce(f.port, 0) >= 1024 AND f.port NOT IN (${PROBED}))`;

const TCP: Record<number, string> = { ...TARGETS, 80: 'Web', 443: 'Secure web', 2375: 'Docker', 5060: 'Internet phones', 5432: 'PostgreSQL', 8080: 'Web', 8443: 'Secure web', 8728: 'MikroTik routers', 9200: 'Elasticsearch', 27017: 'MongoDB', 37215: 'Huawei routers' };
const UDP: Record<number, string> = { 53: 'DNS', 123: 'Time servers', 161: 'Network management', 623: 'Server management', 1434: 'SQL Server', 1900: 'UPnP', 3389: 'Remote Desktop', 5060: 'Internet phones', 11211: 'Memcached' };
function portLabel(key: string) {
  const [protocol, port] = key.split('/') as [string, string];
  if (!port) return protocol ? `${protocol}, no port` : 'No port';
  const name = (protocol === 'UDP' ? UDP : TCP)[Number(port)];
  return name ? `${name} (${port})` : `Port ${port}${protocol === 'TCP' ? '' : ` ${protocol}`}`;
}

// Narrows the log to exactly what an item on the page counted.
export function attemptFilter(view: string): { cond: string; values: (string | number)[] } | null {
  const real = `${ATTEMPT} AND NOT ${SHARING}`;
  if (view === 'all') return { cond: real, values: [] };
  if (view === 'both') return { cond: ATTEMPT, values: [] };
  const [, kind, value] = /^(port|country|ip):(.*)$/.exec(view) ?? [];
  if (kind === 'port' && /^[\w-]*\/\d{0,5}$/.test(value!)) return { cond: `${real} AND coalesce(f.protocol, '') || '/' || coalesce(f.port, '') = ?`, values: [value!] };
  if (kind === 'country' && /^([A-Z]{2}|\?\?)$/.test(value!)) return { cond: `${real} AND coalesce(f.country, '??') = ?`, values: [value!] };
  if (kind === 'ip' && /^[\da-fA-F.:]{2,45}$/.test(value!)) return { cond: `${real} AND f.remote_ip = ?`, values: [value!] };
  return null;
}

// Hours, then days, then weeks that start on a Monday, each with where it ends.
function buckets(since: number, now: number) {
  const span = now - since, out: { t: number; end: number; attempts: number; sharing: number }[] = [];
  const unit = span <= HOUR ? 'minutes' : span <= DAY ? 'hour' : span <= 60 * DAY ? 'day' : 'week';
  const fixed = unit === 'minutes' ? 5 * 60_000 : HOUR;
  let t = unit === 'day' || unit === 'week' ? dayStart(since) : Math.floor(since / fixed) * fixed;
  if (unit === 'week') t = shiftDay(t, -((new Date(t).getDay() + 6) % 7));
  while (t <= now) {
    const end = unit === 'day' ? shiftDay(t, 1) : unit === 'week' ? shiftDay(t, 7) : t + fixed;
    out.push({ t, end, attempts: 0, sharing: 0 });
    t = end;
  }
  return { unit, rows: out };
}

interface Row { time: number; count: number; ip: string; country: string; port: string; policy: string | null; sharing: number }
export interface Change { key: string; label: string; now: number; before: number }
// Big enough to be worth a sentence: doubled or halved, and not just a handful.
const notable = (c: Change) => Math.abs(c.now - c.before) >= 20 && Math.max(c.now, c.before) >= 2 * Math.min(c.now, c.before);

export function trends(db: Db, since: number, now: number, device: string | null = null) {
  const span = now - since, earlier = since - span, lookback = Math.min(since, now - 30 * DAY);
  const first = (db.prepare(`SELECT f.time FROM flows f WHERE ${ATTEMPT} ORDER BY f.time LIMIT 1`).get() as any)?.time as number | undefined;
  // Comparing with a period that was only partly recorded would always look like a rise.
  const comparable = first !== undefined && first <= earlier + Math.min(DAY / 2, span / 10);
  const rows = db.prepare(`SELECT f.time, f.count, f.remote_ip ip, coalesce(f.country, '??') country, coalesce(f.protocol, '') || '/' || coalesce(f.port, '') port, f.policy, ${SHARING} sharing
    FROM flows f WHERE f.time >= ? AND f.time <= ?${device ? ' AND f.device = ?' : ''} AND ${ATTEMPT} ORDER BY f.time`).all(Math.min(comparable ? earlier : since, lookback), now, ...(device ? [device] : [])) as unknown as Row[];

  const { unit, rows: series } = buckets(since, now);
  const total = { now: 0, before: 0 }, sharing = { now: 0, before: 0 }, ips = { now: new Set<string>(), before: new Set<string>() };
  const ports = new Map<string, Change>(), countries = new Map<string, Change>(), rules = new Map<string, number>();
  const seen = new Map<string, { ip: string; country: string; days: Set<number>; attempts: number; ports: Set<string>; last: number }>();
  const sweeps = new Map<string, { ip: string; t: number; ports: Set<string> }>();
  const add = (to: Map<string, Change>, key: string, label: string, when: 'now' | 'before', n: number) => {
    const c = to.get(key) ?? { key, label, now: 0, before: 0 };
    c[when] += n; to.set(key, c);
  };
  let at = 0, day = 0, dayEnd = 0;
  for (const r of rows) {
    const current = r.time >= since, when = current ? 'now' : comparable && r.time >= earlier ? 'before' : null;
    if (current) {
      while (at < series.length - 1 && r.time >= series[at]!.end) at++;
      series[at]![r.sharing ? 'sharing' : 'attempts'] += r.count;
    }
    if (r.sharing) { if (when) sharing[when] += r.count; continue; }
    if (when) {
      total[when] += r.count; ips[when].add(r.ip);
      add(ports, r.port, portLabel(r.port), when, r.count);
      add(countries, r.country, r.country, when, r.count);
    }
    if (current) {
      rules.set(r.policy ?? 'Unnamed rule', (rules.get(r.policy ?? 'Unnamed rule') ?? 0) + r.count);
      if (r.time >= dayEnd) { day = dayStart(r.time); dayEnd = shiftDay(day, 1); }
      const key = `${day} ${r.ip}`, s = sweeps.get(key) ?? { ip: r.ip, t: day, ports: new Set() };
      s.ports.add(r.port); sweeps.set(key, s);
    }
    if (r.time >= lookback) {
      const s = seen.get(r.ip) ?? { ip: r.ip, country: r.country, days: new Set(), attempts: 0, ports: new Set(), last: 0 };
      s.days.add(Math.min(Math.floor((now - r.time) / DAY), Math.round((now - lookback) / DAY) - 1)); s.attempts += r.count; s.ports.add(r.port); s.last = r.time;
      seen.set(r.ip, s);
    }
  }

  const biggest = (m: Map<string, Change>) => [...m.values()].sort((a, b) => Math.max(b.now, b.before) - Math.max(a.now, a.before));
  const moved = (m: Map<string, Change>) => comparable ? [...m.values()].filter(notable).sort((a, b) => Math.abs(b.now - b.before) - Math.abs(a.now - a.before)) : [];
  const movedPorts = moved(ports), rising = movedPorts.filter((c) => c.now > c.before);
  const sweep = [...sweeps.values()].sort((a, b) => b.ports.size - a.ports.size)[0];
  // Time before the history starts isn't quiet, only unrecorded.
  const recorded = series.filter((s) => s.end > (first ?? now)).map((s) => s.attempts).sort((a, b) => a - b);
  const usual = recorded[Math.floor(recorded.length / 2)] ?? 0;
  const peak = series.reduce((a, b) => b.attempts > a.attempts ? b : a);
  const facts = [
    ...rising.slice(0, 2).map((c) => ({ type: 'port', ...c })),
    ...(sweep && sweep.ports.size >= 20 ? [{ type: 'sweep', ip: sweep.ip, t: sweep.t, end: shiftDay(sweep.t, 1), ports: sweep.ports.size }] : []),
    ...(unit !== 'minutes' && peak.attempts >= 20 && peak.attempts >= 2 * usual ? [{ type: 'peak', t: peak.t, end: peak.end, attempts: peak.attempts, usual }] : []),
    ...moved(countries).slice(0, 1).map((c) => ({ type: 'country', ...c })),
    ...movedPorts.filter((c) => c.now < c.before).slice(0, 1).map((c) => ({ type: 'port', ...c })),
  ];
  const rule = [...rules].sort((a, b) => b[1] - a[1])[0];
  return {
    since, earlier, first: first ?? null, comparable, unit, series, total, sharing, addresses: { now: ips.now.size, before: ips.before.size },
    wanted: [...ports.values()].filter((c) => c.now).sort((a, b) => b.now - a.now)[0] ?? null, growing: rising[0] ?? null, facts,
    rule: rule ? { name: rule[0], share: rule[1] / total.now } : null,
    ports: biggest(ports).slice(0, 8), countries: biggest(countries).slice(0, 8),
    days: first === undefined ? 0 : Math.min(Math.round((now - lookback) / DAY), Math.ceil((now - first) / DAY)),
    returning: [...seen.values()].filter((s) => s.days.size >= 3).sort((a, b) => b.days.size - a.days.size || b.attempts - a.attempts).slice(0, 15)
      .map((s) => ({ ip: s.ip, owner: ownerOf(s.ip), country: s.country, days: s.days.size, attempts: s.attempts, ports: s.ports.size, last: s.last })),
  };
}
