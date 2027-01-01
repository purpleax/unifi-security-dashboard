import { getMeta, setMeta, transaction, type Db } from './db.ts';

// Records when each device leaves the network and returns. Call after the device list has been saved.
const MIN = 60_000;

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
  });
}

export const absences = (db: Db, device: string, limit = 20) => db.prepare('SELECT left_at, returned FROM absences WHERE device = ? ORDER BY left_at DESC LIMIT ?').all(device, limit);
