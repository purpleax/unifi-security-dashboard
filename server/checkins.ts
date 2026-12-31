import { getMeta, setMeta, transaction, type Db } from './db.ts';
import { ownerOf } from './owners.ts';
import { listedOn, LISTS } from './threatlists.ts';

// Devices that contact the same place at steady intervals. Plenty of them do so honestly,
// but it is also how malware asks for instructions.
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
// A day shows fast check-ins soon after they start. Slow ones need a week.
const WINDOWS = [DAY, 7 * DAY], LEARN = 7 * DAY, FORGET = 90 * DAY, LEAST = 10;

export interface Rhythm { contacts: number; every: number; regular: number; lasted: number; started: number; last: number }

// Malware often varies its timing by up to 30% to look less regular, so that much is allowed for,
// as are two missed contacts in a row. Short runs can look regular by chance and must be steadier.
export function rhythm(starts: number[]): Rhythm | null {
  const times: number[] = [];
  for (const t of starts.toSorted((a, b) => a - b)) if (!times.length || t - times.at(-1)! > 15_000) times.push(t); // several at once are one contact
  if (times.length < LEAST) return null;
  const gaps = times.slice(1).map((t, i) => t - times[i]!), every = gaps.toSorted((a, b) => a - b)[gaps.length >> 1]!;
  const steady = gaps.filter((g) => { const beats = Math.max(1, Math.round(g / every)); return beats <= 3 && Math.abs(g - beats * every) <= Math.max(5_000, every * 0.3); });
  const regular = steady.length / gaps.length, lasted = steady.reduce((a, b) => a + b, 0);
  if (every < 30_000 || lasted < 2 * HOUR || regular < (times.length < 20 ? 0.85 : 0.7)) return null;
  return { contacts: times.length, every, regular, lasted, started: times[0]!, last: times.at(-1)! };
}

export interface Found extends Rhythm { device: string; name: string; dest: string; ip: string; ports: string; sent: number; country: string | null; blocked: number; listed: string | null }

const read = (db: Db, from: number, to: number) => db.prepare(`SELECT f.device, coalesce(d.name, f.device_name) name, coalesce(f.domain, n.domain, f.remote_ip) dest, f.domain, f.remote_ip ip, f.protocol, f.port,
    f.time - coalesce(f.duration, 0) start, f.up, f.country, f.action = 'blocked' blocked
  FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN devices d ON d.mac = f.device
  WHERE f.time >= ? AND f.time <= ? AND f.kind = 'external' AND f.direction <> 'incoming' AND f.device <> 'gateway' ORDER BY f.time`).all(from, to) as any[];

function search(rows: any[]): Found[] {
  const groups = new Map<string, any[]>(), out: Found[] = [];
  for (const r of rows) { const key = `${r.device} ${r.dest}`, g = groups.get(key); if (g) g.push(r); else groups.set(key, [r]); }
  for (const g of groups.values()) {
    const beat = g.length >= LEAST && rhythm(g.map((r) => r.start));
    if (!beat) continue;
    const last = g.at(-1), sent = g.map((r) => r.up ?? 0).sort((a, b) => a - b);
    const ports = [...new Set(g.map((r) => r.port ? `${r.protocol}/${r.port}` : r.protocol))];
    const lists = new Set(g.map((r) => listedOn(r.ip, r.domain)));
    out.push({ ...beat, device: last.device, name: last.name, dest: last.dest, ip: last.ip, country: last.country, sent: sent[sent.length >> 1],
      ports: ports.slice(0, 2).join(', ') + (ports.length > 2 ? ` +${ports.length - 2}` : ''),
      blocked: g.filter((r) => r.blocked).length / g.length, listed: LISTS.find((l) => lists.has(l.name))?.name ?? null });
  }
  return out;
}

export function findCheckins(db: Db, now: number): Found[] {
  const rows = read(db, now - Math.max(...WINDOWS), now), found = new Map<string, Found>();
  // The shorter window describes a check-in as it is now, so it wins.
  for (const w of WINDOWS) for (const f of search(rows.filter((r) => r.start >= now - w))) { const key = `${f.device} ${f.dest}`; if (!found.has(key)) found.set(key, f); }
  return [...found.values()];
}

export const spoken = (ms: number) => ms < 90_000 ? 'every minute' : ms < 90 * MIN ? `every ${Math.round(ms / MIN)} minutes` : `every ${Math.round(ms / HOUR)} hours`;
const day = (t: number) => new Date(t).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
const serious = (list: string | null) => LISTS.some((l) => l.alert && l.name === list);

// Check-ins are only new once the dashboard has watched for a week, or everything would be.
export function learnedAt(db: Db) {
  const from = (db.prepare('SELECT min(time) t FROM wan').get() as any).t as number | null;
  return from === null ? Infinity : from + LEARN;
}

export function checkCheckins(db: Db, now = Date.now()) {
  const learned = learnedAt(db), known = db.prepare('SELECT first, warned FROM checkins WHERE device = ? AND dest = ?');
  const save = db.prepare(`INSERT INTO checkins (device, dest, ip, ports, country, listed, every, contacts, regular, lasted, sent, blocked, first, last, new, warned) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT (device, dest) DO UPDATE SET ip = excluded.ip, ports = excluded.ports, country = excluded.country, listed = excluded.listed, every = excluded.every, contacts = excluded.contacts, regular = excluded.regular,
      lasted = excluded.lasted, sent = excluded.sent, blocked = excluded.blocked, last = max(last, excluded.last), warned = excluded.warned`);
  const expected = db.prepare('SELECT 1 FROM expected WHERE device = ? AND key = ?'), contact = db.prepare('SELECT min(time) t FROM flows WHERE device = ? AND remote_ip = ?');
  const alert = db.prepare(`INSERT OR REPLACE INTO alerts (id, time, kind, severity, title, detail, device, signals) VALUES (?, ?, 'checkin', ?, ?, ?, ?, ?)`);
  const store = (f: Found, isNew: boolean, warned: boolean) => save.run(f.device, f.dest, f.ip, f.ports, f.country, f.listed, f.every, f.contacts, f.regular, f.lasted, f.sent, f.blocked, f.started, f.last, Number(isNew), Number(warned));
  const first = getMeta(db, 'checkins_since') === undefined;
  const past: Found[] = [];
  // The first time, look back over what is already stored so that old check-ins aren't taken for new ones.
  if (first) {
    const seen = new Map<string, number>(), key = (r: any) => `${r.device} ${r.dest}`;
    const all = read(db, now - 30 * DAY, now);
    for (const r of all) seen.set(key(r), (seen.get(key(r)) ?? 0) + 1);
    const rows = all.filter((r) => seen.get(key(r))! >= LEAST);
    for (let end = now - 30 * DAY + DAY; end < now; end += DAY / 2) past.push(...search(rows.filter((r) => r.start >= end - DAY && r.start < end)));
  }
  const found = findCheckins(db, now);
  transaction(db, () => {
    for (const f of past) store(f, false, false);
    for (const f of found) {
      const row = known.get(f.device, f.dest) as any, bad = serious(f.listed), key = `checkin:${f.dest}`;
      const isNew = !row && !first && f.started >= learned;
      const raise = bad ? !row?.warned : isNew && !expected.get(f.device, key);
      store(f, isNew, Boolean(row?.warned) || bad);
      if (!raise) continue;
      const owner = ownerOf(f.ip), hours = Math.max(2, Math.round(f.lasted / HOUR));
      const text = `${f.name} contacts ${f.dest}${owner ? ` (${owner})` : ''} about ${spoken(f.every)}: ${f.contacts.toLocaleString('en')} times over ${hours} hours${f.blocked === 1 ? ', all blocked' : ''}. First seen contacting ${f.ip} on ${day((contact.get(f.device, f.ip) as any).t)}`;
      alert.run(`checkin:${f.device}:${f.dest}`, f.last, bad ? 'critical' : 'warning', bad ? `Regular check-in to something on a threat list: ${f.listed}` : 'New regular check-in', text, f.device, JSON.stringify([{ key, value: 1, weight: 2, text }]));
    }
    db.prepare('DELETE FROM checkins WHERE last < ?').run(now - FORGET);
    if (first) setMeta(db, 'checkins_since', now);
  });
}

export function checkins(db: Db, device: string | null, now = Date.now()) {
  const learned = learnedAt(db);
  const rows = db.prepare(`SELECT c.*, coalesce(d.name, (SELECT device_name FROM flows WHERE device = c.device ORDER BY time DESC LIMIT 1), c.device) name, ip_owner(c.ip) owner,
      EXISTS (SELECT 1 FROM expected e WHERE e.device = c.device AND e.key = 'checkin:' || c.dest) expected
    FROM checkins c LEFT JOIN devices d ON d.mac = c.device ${device ? 'WHERE c.device = ?' : ''} ORDER BY c.last DESC`).all(...(device ? [device] : [])) as any[];
  return {
    learned: Number.isFinite(learned) ? learned : null, checked: getMeta(db, 'checkins_since') !== undefined,
    // Three missed contacts, and at least an hour, means it has stopped.
    rows: rows.map((r) => ({ ...r, serious: serious(r.listed), running: now - r.last <= Math.max(HOUR, r.every * 3.5) })),
  };
}
