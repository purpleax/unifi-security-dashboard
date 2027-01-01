import { transaction, type Db } from './db.ts';
import { ownerOf } from './owners.ts';

// A device swapping data directly with many strangers, as file sharing, some streaming apps and
// some malware do. Ordinary apps talk to a few companies, nearly always by name.
const DAY = 24 * 3_600_000;
const ADDRESSES = 10, NETWORKS = 5, QUIET = 7 * DAY;
// Needs ip_names joined as n. Leaves out web traffic, DNS, and the servers that help set up calls.
export const PEERS = `f.kind = 'external' AND f.direction <> 'incoming' AND f.action <> 'blocked' AND f.protocol = 'UDP' AND f.port >= 1024
  AND f.port NOT IN (3478, 3479, 5349, 19302) AND f.domain IS NULL AND n.domain IS NULL`;

export interface Peers { device: string; name: string; addresses: number; countries: number; sent: number; last: number }

export function findPeers(db: Db, now: number): Peers[] {
  const rows = db.prepare(`SELECT f.device, coalesce(d.name, f.device_name) name, f.remote_ip ip, f.country, sum(f.up) up, max(f.time) last
    FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN devices d ON d.mac = f.device
    WHERE f.time >= ? AND f.time <= ? AND f.device <> 'gateway' AND ${PEERS} GROUP BY f.device, f.remote_ip`).all(now - DAY, now) as any[];
  const devices = new Map<string, Peers & { where: Set<string>; networks: Set<string> }>();
  for (const r of rows) {
    let p = devices.get(r.device);
    if (!p) devices.set(r.device, p = { device: r.device, name: r.name, addresses: 0, countries: 0, sent: 0, last: 0, where: new Set(), networks: new Set() });
    p.addresses++; p.sent += r.up ?? 0; p.last = Math.max(p.last, r.last);
    if (r.country) p.where.add(r.country);
    // Without the owner list, the first half of the address is near enough.
    p.networks.add(ownerOf(r.ip) ?? r.ip.split(/[.:]/).slice(0, 2).join('.'));
  }
  return [...devices.values()].filter((p) => p.addresses >= ADDRESSES && p.networks.size >= NETWORKS).map(({ where, networks, ...p }) => ({ ...p, countries: where.size }));
}

const size = (n: number) => n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : `${Math.round(n / 1e3)} KB`;

export function checkPeers(db: Db, now = Date.now()) {
  const found = findPeers(db, now), expected = db.prepare("SELECT 1 FROM expected WHERE device = ? AND key = 'peers'"), known = db.prepare('SELECT time, dismissed FROM alerts WHERE id = ?');
  const save = db.prepare("INSERT OR REPLACE INTO alerts (id, time, kind, severity, title, detail, dismissed, device, signals) VALUES (?, ?, 'peers', 'warning', 'Swapping data with many strangers', ?, ?, ?, ?)");
  transaction(db, () => {
    for (const p of found) {
      if (expected.get(p.device)) continue;
      const id = `peers:${p.device}`, old = known.get(id) as any;
      if (old && p.last <= old.time) continue;
      // One alert for each device, kept up to date. Once dismissed, it only returns after a quiet week.
      const dismissed = old && p.last - old.time < QUIET ? old.dismissed : 0;
      const text = `${p.name} connected directly to ${p.addresses.toLocaleString('en')} unnamed addresses in ${p.countries === 1 ? 'one country' : `${p.countries} countries`} within a day${p.sent >= 1000 ? `, and sent them ${size(p.sent)}` : ''}. File sharing and some streaming apps do this, and so does some malware`;
      save.run(id, p.last, text, dismissed, p.device, JSON.stringify([{ key: 'peers', value: 1, weight: 2, text }]));
    }
  });
}
