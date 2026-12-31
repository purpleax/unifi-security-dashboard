// Connections from the internet that the gateway let through.
import type { Db } from './db.ts';
import { getMeta } from './db.ts';

const DAY = 86_400_000;
// What usually listens on a port. Only a hint: anything can use any port.
const USUAL: Record<string, string> = {
  'TCP/21': 'FTP', 'TCP/22': 'SSH', 'TCP/23': 'Telnet', 'TCP/80': 'Web', 'TCP/443': 'Web', 'UDP/500': 'IPsec VPN', 'UDP/4500': 'IPsec VPN', 'UDP/1194': 'OpenVPN', 'TCP/3389': 'Remote desktop',
  'TCP/5000': 'Synology DSM', 'TCP/5001': 'Synology DSM', 'TCP/6881': 'BitTorrent', 'UDP/6881': 'BitTorrent', 'TCP/16881': 'BitTorrent', 'UDP/16881': 'BitTorrent',
  'TCP/32400': 'Plex', 'UDP/41641': 'Tailscale', 'UDP/51820': 'WireGuard', 'UDP/3074': 'Xbox',
};

export interface Source {
  protocol: string; port: number | null; ip: string; owner: string | null; listed: string | null; country: string | null; domain: string | null; flows: number; bytes: number; sent: number | null;
  first: number; last: number; policy: string | null; devices: { id: string; name: string }[]; certain: boolean;
}

// The gateway logs forwarded connections against its own public address, not the
// device they reach. A device that also talks to the same outside address is the
// likely target; failing that, whichever device most of that port's traffic points to.
export function inbound(db: Db, since: number, device: string | null) {
  const rows = db.prepare(`SELECT f.protocol, f.port, f.remote_ip ip, ip_owner(f.remote_ip) owner, listed(f.remote_ip, NULL) listed, f.device, coalesce(d.name, f.device_name) name, min(f.country) country, n.domain, sum(f.count) flows,
      sum(f.bytes) bytes, CASE WHEN count(f.up) = count(*) THEN sum(f.up) END sent, min(f.time) first, max(f.time) last, max(f.policy) policy
    FROM flows f LEFT JOIN devices d ON d.mac = f.device LEFT JOIN ip_names n ON n.ip = f.remote_ip
    WHERE f.time >= ? AND f.kind = 'external' AND f.direction = 'incoming' AND f.action <> 'blocked'
    GROUP BY f.protocol, f.port, f.remote_ip, f.device`).all(since) as any[];
  const talks = db.prepare(`SELECT f.device id, coalesce(d.name, f.device_name) name FROM flows f LEFT JOIN devices d ON d.mac = f.device
    WHERE f.remote_ip = ? AND f.time >= ? AND f.direction <> 'incoming' AND f.action <> 'blocked' AND f.device <> 'gateway' GROUP BY f.device ORDER BY sum(f.count) DESC LIMIT 5`);
  const sources: Source[] = rows.map(({ device: id, name, ...r }) => ({
    ...r, certain: id !== 'gateway', devices: id !== 'gateway' ? [{ id, name }] : talks.all(r.ip, since - 7 * DAY) as any[],
  }));

  const ports = new Map<string, Source[]>();
  for (const s of sources) { const k = `${s.protocol}/${s.port ?? '-'}`; ports.set(k, [...ports.get(k) ?? [], s]); }
  const firstEver = db.prepare(`SELECT min(time) t FROM flows WHERE kind = 'external' AND direction = 'incoming' AND action <> 'blocked' AND protocol = ? AND port IS ?`);
  const groups = [...ports].map(([key, list]) => {
    const votes = new Map<string, { id: string; name: string; n: number }>();
    for (const s of list) for (const d of s.devices) votes.set(d.id, { ...d, n: (votes.get(d.id)?.n ?? 0) + 1 });
    const devices = [...votes.values()].sort((a, b) => b.n - a.n).slice(0, 5).map(({ id, name }) => ({ id, name }));
    const matched = list.filter((s) => s.devices.length).length;
    for (const s of list) if (!s.devices.length && devices.length) s.devices = devices;
    return {
      id: key, usual: USUAL[key] ?? null, devices, certain: list.every((s) => s.certain), matched, sources: list.length,
      countries: [...new Set(list.map((s) => s.country).filter(Boolean))].length, flows: list.reduce((n, s) => n + s.flows, 0),
      bytes: list.reduce((n, s) => n + s.bytes, 0),
      // Older records have no separate figure for what was sent.
      sent: list.some((s) => s.sent === null) ? null : list.reduce((n, s) => n + s.sent!, 0),
      first: (firstEver.get(list[0]!.protocol, list[0]!.port) as any).t as number, last: Math.max(...list.map((s) => s.last)),
      policies: [...new Set(list.map((s) => s.policy).filter(Boolean))],
      list: list.sort((a, b) => b.flows - a.flows || b.last - a.last).slice(0, 200),
    };
  }).filter((g) => !device || g.devices.some((d) => d.id === device)).sort((a, b) => b.flows - a.flows);
  return { groups, ways: JSON.parse(getMeta(db, 'ways_in') ?? 'null') as WaysIn | null };
}

export interface WaysIn { at: number; upnp: boolean; forwards: { name: string; protocol: string; port: string; to: string }[]; rules: string[] }
// Keeps only what the page shows; the gateway's answers hold much more.
export function waysIn(settings: any, forwards: any, policies: any, zones: any, at: number): WaysIn {
  if (!Array.isArray(settings?.data) || !Array.isArray(forwards?.data) || !Array.isArray(policies) || !Array.isArray(zones)) throw new Error('unexpected answer');
  const outside = new Set(zones.filter((z: any) => z.zone_key === 'external' || z.name === 'External').map((z: any) => z._id ?? z.id));
  if (!outside.size) throw new Error('no External zone in the answer');
  const usg = settings.data.find((s: any) => s.key === 'usg') ?? settings.data[0];
  return {
    at, upnp: Boolean(usg?.upnp_enabled || usg?.upnp_nat_pmp_enabled),
    forwards: forwards.data.filter((f: any) => f.enabled !== false).map((f: any) => ({ name: f.name || 'Unnamed', protocol: f.proto ?? '', port: String(f.dst_port ?? ''), to: `${f.fwd ?? ''}${f.fwd_port ? `:${f.fwd_port}` : ''}` })),
    rules: policies.filter((p: any) => p.enabled && p.action === 'ALLOW' && !p.predefined && outside.has(p.source?.zone_id)).map((p: any) => p.name || 'Unnamed'),
  };
}
