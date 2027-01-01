import type { Db } from './db.ts';
import { ownerOf } from './owners.ts';

// A device swapping data directly with many strangers, as file sharing, some streaming apps and
// some malware do. Ordinary apps talk to a few companies, nearly always by name.
const DAY = 24 * 3_600_000;
const ADDRESSES = 10, NETWORKS = 5;
// Needs ip_names joined as n. Leaves out web traffic, DNS, and the servers that help set up calls.
export const PEERS = `f.kind = 'external' AND f.direction <> 'incoming' AND f.action <> 'blocked' AND f.protocol = 'UDP' AND f.port >= 1024
  AND f.port NOT IN (3478, 3479, 5349, 19302) AND f.domain IS NULL AND n.domain IS NULL`;

// Devices that did this on at least one day. Days are counted back from now, and always at least one.
export function findPeers(db: Db, since: number, now: number, device: string | null = null) {
  const rows = db.prepare(`SELECT f.device, coalesce(d.name, f.device_name) name, CAST((? - f.time) / ${DAY} AS INTEGER) day, f.remote_ip ip, f.country, sum(f.up) up, max(f.time) last
    FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN devices d ON d.mac = f.device
    WHERE f.time >= ? AND f.time <= ? AND f.device <> 'gateway' ${device ? 'AND f.device = ?' : ''} AND ${PEERS} GROUP BY f.device, day, f.remote_ip`).all(now, Math.min(since, now - DAY), now, ...(device ? [device] : [])) as any[];
  const days = new Map<string, any[]>();
  for (const r of rows) { const key = `${r.device} ${r.day}`; const list = days.get(key); if (list) list.push(r); else days.set(key, [r]); }
  const found = new Map<string, { device: string; name: string; days: number; busiest: number; sent: number | null; last: number; ips: Set<string>; where: Set<string> }>();
  for (const list of days.values()) {
    // Without the owner list, the first half of the address is near enough.
    if (list.length < ADDRESSES || new Set(list.map((r) => ownerOf(r.ip) ?? r.ip.split(/[.:]/).slice(0, 2).join('.'))).size < NETWORKS) continue;
    const { device, name } = list[0], p = found.get(device) ?? { device, name, days: 0, busiest: 0, sent: null, last: 0, ips: new Set(), where: new Set() };
    p.days++; p.busiest = Math.max(p.busiest, list.length);
    for (const r of list) { p.ips.add(r.ip); if (r.country) p.where.add(r.country); if (r.up !== null) p.sent = (p.sent ?? 0) + r.up; p.last = Math.max(p.last, r.last); }
    found.set(device, p);
  }
  const expected = db.prepare("SELECT 1 FROM expected WHERE device = ? AND key = 'peers'");
  return [...found.values()].map(({ ips, where, ...p }) => ({ ...p, addresses: ips.size, countries: where.size, expected: Boolean(expected.get(p.device)) })).sort((a, b) => b.addresses - a.addresses);
}
