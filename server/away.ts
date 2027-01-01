import { getMeta, setMeta, transaction, type Db } from './db.ts';

// Records when each device leaves and returns, and alerts when one the user chose is away too long.
const MIN = 60_000, DAY = 24 * 60 * MIN;
// How long a device may be away, in minutes. 0 means the user said not to watch it.
export const LIMITS = [15, 30, 60, 240, 720, 1440, 2880, 10_080];

// The kinds of device worth suggesting. The name or maker has to make it clear what it is.
const KINDS: [kind: string, minutes: number, match: RegExp][] = [
  ['Smoke alarm', 2880, /nest protect|smoke|first alert/i], // on battery, these connect about once a day
  ['Camera', 30, /nest.?cam|camera|doorbell|\bcam\b|^t?c\d{3}\b/i],
  ['Storage', 30, /synology|qnap|\bnas\b/i],
  ['Smart home hub', 60, /^h\d{3}\b|\bbridge\b|home ?assistant|(?<!nest )\bhub\b/i],
];
export const kindOf = (name: string, vendor: string | null) => KINDS.find(([, , match]) => match.test(name) || match.test(vendor ?? ''));

const span = (ms: number) => {
  const m = Math.max(1, Math.round(ms / MIN)), some = (n: number, unit: string) => `${n} ${unit}${n === 1 ? '' : 's'}`;
  if (m < 60) return some(m, 'minute');
  if (m < 2880) return m % 60 ? `${some(Math.floor(m / 60), 'hour')} ${some(m % 60, 'minute')}` : some(m / 60, 'hour');
  return some(Math.round(m / 1440), 'day');
};

// Call after the device list has been saved.
export function trackAway(db: Db, now = Date.now()) {
  const open = new Map((db.prepare('SELECT device, left_at FROM absences WHERE returned IS NULL').all() as any[]).map((a) => [a.device, a.left_at as number]));
  const leave = db.prepare('INSERT OR IGNORE INTO absences VALUES (?, ?, NULL)'), back = db.prepare('UPDATE absences SET returned = ? WHERE device = ? AND returned IS NULL');
  transaction(db, () => {
    if (getMeta(db, 'away_since') === undefined) setMeta(db, 'away_since', now);
    for (const d of db.prepare('SELECT mac, online, last_seen FROM devices WHERE last_seen > 0').all() as any[]) {
      const left = open.get(d.mac);
      if (d.online) { if (left !== undefined) back.run(now, d.mac); continue; }
      // Battery devices can connect and leave again between two readings.
      if (left !== undefined && d.last_seen <= left + 5 * MIN) continue;
      if (left !== undefined) back.run(d.last_seen, d.mac);
      leave.run(d.mac, d.last_seen);
    }
    checkAway(db, now);
  });
}

// One alert for each device. It changes to "back online" when the device returns.
function checkAway(db: Db, now: number) {
  const known = db.prepare('SELECT severity FROM alerts WHERE id = ?'), last = db.prepare('SELECT left_at, returned FROM absences WHERE device = ? AND returned IS NOT NULL ORDER BY left_at DESC LIMIT 1');
  const raise = db.prepare("INSERT OR REPLACE INTO alerts (id, time, kind, severity, title, detail, dismissed, device) VALUES (?, ?, 'offline', 'warning', ?, ?, 0, ?)");
  const settle = db.prepare("UPDATE alerts SET time = ?, severity = 'good', title = ?, detail = ? WHERE id = ?");
  for (const d of db.prepare('SELECT d.mac, d.name, d.online, d.last_seen, w.minutes FROM watched w JOIN devices d ON d.mac = w.device WHERE w.minutes > 0 AND d.last_seen > 0').all() as any[]) {
    const id = `offline:${d.mac}`, old = (known.get(id) as any)?.severity as string | undefined, waiting = old !== undefined && old !== 'good';
    const overdue = !d.online && now - d.last_seen >= d.minutes * MIN;
    if (overdue && !waiting) raise.run(id, now, `Offline: ${d.name}`, `Not seen on your network for longer than the ${span(d.minutes * MIN)} you allow`, d.mac);
    if (!overdue && waiting) {
      const a = last.get(d.mac) as any;
      settle.run(now, `Back online: ${d.name}`, a ? `It was away for ${span(a.returned - a.left_at)}` : 'It has returned to your network', id);
    }
  }
}

export function watch(db: Db, device: string, minutes: number, now = Date.now()) {
  if (!(minutes === 0 || LIMITS.includes(minutes)) || !db.prepare('SELECT 1 FROM devices WHERE mac = ?').get(device)) return false;
  transaction(db, () => {
    db.prepare('INSERT OR REPLACE INTO watched VALUES (?, ?, ?)').run(device, minutes, now);
    db.prepare('DELETE FROM alerts WHERE id = ?').run(`offline:${device}`); // judged again under the new limit
    checkAway(db, now);
  });
  return true;
}

export const absences = (db: Db, device: string, limit = 20) => db.prepare('SELECT left_at, returned FROM absences WHERE device = ? ORDER BY left_at DESC LIMIT ?').all(device, limit);
export const watching = (db: Db, device: string) => ((db.prepare('SELECT minutes FROM watched WHERE device = ?').get(device) as any)?.minutes ?? 0) as number;

export function away(db: Db, now: number) {
  const rows = db.prepare(`SELECT d.mac id, d.name, d.ip, d.vendor, d.online, d.last_seen, w.minutes, a.times, a.longest
    FROM devices d LEFT JOIN watched w ON w.device = d.mac
    LEFT JOIN (SELECT device, count(*) times, max(returned - left_at) longest FROM absences WHERE returned >= ? GROUP BY device) a ON a.device = d.mac
    ORDER BY d.online, d.name COLLATE NOCASE`).all(now - 30 * DAY) as any[];
  const suggested = rows.filter((r) => r.minutes === null && (r.online || now - r.last_seen < 14 * DAY)).flatMap((r) => {
    const kind = kindOf(r.name, r.vendor);
    if (!kind) return [];
    // Leave room for twice its longest time away, so what it normally does stays quiet.
    const need = Math.max(kind[1], (r.longest ?? 0) * 2 / MIN);
    return [{ ...r, kind: kind[0], minutes: LIMITS.find((l) => l >= need) ?? LIMITS.at(-1) }];
  });
  return { since: Number(getMeta(db, 'away_since') ?? now), watched: rows.filter((r) => r.minutes > 0), suggested, others: rows.filter((r) => !r.minutes).map(({ id, name, ip }) => ({ id, name, ip })).sort((a, b) => a.name.localeCompare(b.name)) };
}
