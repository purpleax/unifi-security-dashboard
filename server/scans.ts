import { getMeta, setMeta, transaction, type Db } from './db.ts';

// One of your own devices trying many others, or many ways into one. Malware does this to find
// somewhere to spread. Only TCP counts: video calls and file sharing try many UDP ports honestly.
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const ADDRESSES = 5, PORTS = 10;
// Ways in that attackers look for. Few home devices have a reason to try any of them on several addresses.
export const TARGETS: Record<number, string> = {
  21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'email', 135: 'Windows RPC', 139: 'Windows file sharing', 445: 'Windows file sharing', 1433: 'SQL Server', 2323: 'Telnet', 3306: 'MySQL',
  3389: 'Remote Desktop', 5555: 'Android debugging', 5900: 'VNC', 6379: 'Redis', 7547: 'router management', 8291: 'MikroTik routers',
};
// What the log shows for an alert: everything the device tried on that port, or at that address.
export function scanFilter(scan: string): { cond: string; value: string | number } | null {
  const own = "f.direction <> 'incoming' AND f.protocol = 'TCP' AND";
  const port = /^port:(\d{1,5})$/.exec(scan), host = /^host:([\da-fA-F.:]{2,45})$/.exec(scan);
  return port ? { cond: `${own} f.port = ?`, value: Number(port[1]) } : host ? { cond: `${own} f.remote_ip = ?`, value: host[1]! } : null;
}

export interface Scan { device: string; name: string; key: string; tried: number; from: number; to: number; last: number; blocked: number; gateway: boolean }

export function findScans(db: Db, since: number, now: number): Scan[] {
  const rows = db.prepare(`SELECT f.device, coalesce(d.name, f.device_name) name, f.remote_ip ip, f.port, f.kind, f.time - coalesce(f.duration, 0) start, f.action = 'blocked' blocked
    FROM flows f LEFT JOIN devices d ON d.mac = f.device
    WHERE f.time >= ? AND f.time <= ? AND f.protocol = 'TCP' AND f.direction <> 'incoming' AND f.device <> 'gateway' AND f.port IS NOT NULL AND f.kind IN ('external', 'local', 'gateway') ORDER BY start`).all(since, now) as any[];
  const groups = new Map<string, any[]>(), out: Scan[] = [];
  const add = (key: string, r: any) => { const k = `${r.device} ${key}`, g = groups.get(k); if (g) g.push(r); else groups.set(k, [r]); };
  for (const r of rows) {
    if (r.kind === 'local' || r.kind === 'external' && TARGETS[r.port]) add(`scan:port:${r.port}`, r);
    add(`scan:host:${r.ip}`, r);
  }
  for (const [k, g] of groups) {
    const key = k.slice(k.indexOf(' ') + 1), byPort = key.startsWith('scan:port:'), limit = byPort ? ADDRESSES : PORTS;
    if (g.length < limit) continue;
    const seen = new Map<any, number>(), of = (r: any) => byPort ? r.ip : r.port;
    let i = 0, best: Scan | null = null;
    for (const [j, r] of g.entries()) {
      seen.set(of(r), (seen.get(of(r)) ?? 0) + 1);
      for (; r.start - g[i].start > HOUR; i++) { const v = of(g[i]), n = seen.get(v)! - 1; if (n) seen.set(v, n); else seen.delete(v); }
      if (seen.size < limit) continue;
      if (!best || seen.size > best.tried) {
        const part = g.slice(i, j + 1);
        best = { device: r.device, name: r.name, key, tried: seen.size, from: part[0].start, to: r.start, last: r.start, blocked: part.filter((x) => x.blocked).length / part.length, gateway: r.kind === 'gateway' };
      } else best.last = r.start;
    }
    if (best) out.push(best);
  }
  return out;
}

function describe(s: Scan) {
  const took = Math.round((s.to - s.from) / MIN), time = took < 1 ? 'under a minute' : took === 1 ? 'a minute' : `${took} minutes`, value = s.key.slice(10);
  const what = s.key.startsWith('scan:port:') ? `${s.tried} addresses on port ${value}${TARGETS[Number(value)] ? ` (${TARGETS[Number(value)]})` : ''}` : `${s.tried} ports on ${s.gateway ? `the gateway, ${value},` : value}`;
  return `${s.name} tried ${what} in ${time}${s.blocked === 1 ? ', all blocked' : s.blocked ? ', some blocked' : ''}`;
}

export function checkScans(db: Db, now = Date.now()) {
  // Goes back to where the last check had read up to, so nothing is missed after an outage.
  const before = Number(getMeta(db, 'scans_until') ?? 0), until = Number(getMeta(db, 'flows_until') ?? now);
  const found = findScans(db, before ? Math.min(before, now) - 2 * HOUR : now - 7 * DAY, now);
  const expected = db.prepare('SELECT 1 FROM expected WHERE device = ? AND key = ?'), known = db.prepare('SELECT time, dismissed FROM alerts WHERE id = ?');
  const save = db.prepare("INSERT OR REPLACE INTO alerts (id, time, kind, severity, title, detail, device, signals) VALUES (?, ?, 'scan', ?, ?, ?, ?, ?)");
  transaction(db, () => {
    for (const s of found) {
      if (expected.get(s.device, s.key)) continue;
      const id = `${s.key}:${s.device}`, old = known.get(id) as any;
      // One alert for each scan, kept up to date. Once dismissed, it only returns if it's still going a day later.
      if (old && (s.last <= old.time || old.dismissed && s.last - old.time < DAY)) continue;
      const byPort = s.key.startsWith('scan:port:'), bad = byPort && Boolean(TARGETS[Number(s.key.slice(10))]), text = describe(s);
      save.run(id, s.last, bad ? 'critical' : 'warning', byPort ? 'One device is trying many others' : 'One device is trying many ports', text, s.device, JSON.stringify([{ key: s.key, value: 1, weight: 2, text }]));
    }
    setMeta(db, 'scans_until', until);
  });
}

// Strangers look for open ports all day and the gateway stops them, so these are listed without an alert.
export const outsideScans = (db: Db, since: number, device: string | null) => db.prepare(`SELECT f.remote_ip ip, ip_owner(f.remote_ip) owner, listed(f.remote_ip, NULL) listed, min(f.country) country,
    count(DISTINCT f.port) tried, group_concat(DISTINCT f.port) ports, sum(f.count) flows, min(f.time) first, max(f.time) last
  FROM flows f WHERE f.time >= ?${device ? ' AND f.device = ?' : ''} AND f.kind = 'external' AND f.direction = 'incoming' AND f.action = 'blocked'
  GROUP BY f.remote_ip HAVING tried >= ${ADDRESSES} ORDER BY tried DESC LIMIT 50`).all(...(device ? [since, device] : [since])).map((r: any) => ({ ...r, ports: r.ports.split(',').slice(0, 6).join(', ') + (r.tried > 6 ? '…' : '') }));
