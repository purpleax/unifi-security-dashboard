// Which DNS service each device uses, and whether that is the one you chose.
import { getMeta, type Db } from './db.ts';
import { isPrivate, resolverName } from './flow.ts';

const DAY = 86_400_000;
// Names used for DNS over HTTPS. On port 443 nothing else gives it away, so an
// unlisted service looks like ordinary web traffic and can't be spotted.
const RELAY = 'iCloud Private Relay';
const HTTPS_NAMES: [string, string][] = [
  ['dns.google', 'Google DNS'], ['dns.google.com', 'Google DNS'], ['cloudflare-dns.com', 'Cloudflare DNS'], ['one.one.one.one', 'Cloudflare DNS'], ['dns.quad9.net', 'Quad9'],
  ['doh.opendns.com', 'OpenDNS'], ['dns.nextdns.io', 'NextDNS'], ['dns.controld.com', 'Control D'], ['freedns.controld.com', 'Control D'], ['adguard-dns.com', 'AdGuard DNS'], ['dns.adguard.com', 'AdGuard DNS'],
  ['cleanbrowsing.org', 'CleanBrowsing'], ['dns.mullvad.net', 'Mullvad DNS'], ['dns0.eu', 'dns0.eu'],
  ['mask.icloud.com', RELAY], ['mask-h2.icloud.com', RELAY], ['mask.apple-dns.net', RELAY],
  ['apple-relay.cloudflare.com', RELAY], ['apple-relay.fastly-edge.com', RELAY], ['apple-relay.akamaized.net', RELAY],
];
const byName = (domain: string | null) => domain ? HTTPS_NAMES.find(([n]) => domain === n || domain.endsWith(`.${n}`))?.[1] ?? null : null;

// The DNS service behind an outside connection, or null when it isn't DNS.
export function dnsProvider(ip: string, port: number | null, domain: string | null): string | null {
  if (port === 53 || port === 853) return resolverName(ip) ?? byName(domain) ?? ip;
  return port === 443 ? byName(domain) ?? resolverName(ip) : null;
}
export const dnsMethod = (port: number, provider: string) => port === 53 ? 'Plain' : port === 853 ? 'Encrypted (DoT)' : provider === RELAY ? 'Private relay' : 'Encrypted (DoH)';

export interface Chosen { at: number; servers: string[]; providers: string[] }
// Keeps only the DNS servers; the gateway's answer holds much more, including secrets.
export function chosenDns(networks: any, doh: any, at: number): Chosen {
  if (!Array.isArray(networks?.data)) throw new Error('unexpected answer');
  const servers = new Set<string>(), take = (n: any, keys: string[]) => keys.forEach((k) => { if (typeof n[k] === 'string' && n[k]) servers.add(n[k]); });
  for (const n of networks.data) {
    if (n.enabled === false) continue;
    if (n.purpose === 'wan') {
      if (n.wan_dns_preference === 'manual') take(n, ['wan_dns1', 'wan_dns2', 'wan_dns3', 'wan_dns4']);
      if (n.wan_ipv6_dns_preference === 'manual') take(n, ['wan_ipv6_dns1', 'wan_ipv6_dns2']);
    } else if (n.dhcpd_dns_enabled) take(n, ['dhcpd_dns_1', 'dhcpd_dns_2', 'dhcpd_dns_3', 'dhcpd_dns_4']);
  }
  const providers = new Set([...servers].map(resolverName).filter((p) => p !== null));
  const secure = doh?.data?.find((s: any) => s.key === 'doh') ?? doh?.data?.[0];
  if (secure?.state && secure.state !== 'off') for (const name of secure.server_names ?? []) {
    const match = HTTPS_NAMES.find(([, p]) => String(name).toLowerCase().replace(/[^a-z0-9]/g, '').startsWith(p.toLowerCase().replace(/ dns$/, '').replace(/[^a-z0-9]/g, '')));
    if (match) providers.add(match[1]);
  }
  return { at, servers: [...servers].filter((s) => !isPrivate(s)), providers: [...providers] };
}
const chosen = (db: Db) => JSON.parse(getMeta(db, 'dns_chosen') ?? 'null') as Chosen | null;

export function dnsUse(db: Db, since: number, device: string | null) {
  const rows = db.prepare(`SELECT f.device, coalesce(d.name, f.device_name) name, f.remote_ip ip, f.port, f.kind,
      CASE WHEN f.kind = 'external' THEN dns_provider(f.remote_ip, f.port, f.domain) END provider,
      sum(f.count) flows, min(f.time) first, max(f.time) last, sum(CASE WHEN f.action = 'blocked' THEN f.count ELSE 0 END) blocked
    FROM flows f LEFT JOIN devices d ON d.mac = f.device
    WHERE f.time >= ?${device ? ' AND f.device = ?' : ''} AND f.direction <> 'incoming' AND f.device <> 'gateway' AND f.port IN (53, 853, 443)
      AND (f.port <> 443 OR f.kind = 'external' AND dns_provider(f.remote_ip, f.port, f.domain) IS NOT NULL)
    GROUP BY f.device, f.remote_ip, f.port, provider ORDER BY name COLLATE NOCASE, flows DESC`).all(...(device ? [since, device] : [since])) as any[];
  const mine = chosen(db), agreed = new Set((db.prepare("SELECT device, key FROM expected WHERE key LIKE 'dns:%'").all() as any[]).map((e) => `${e.device} ${e.key}`));
  return {
    chosen: mine,
    rows: rows.map((r) => ({
      ...r, type: dnsMethod(r.port, r.provider),
      // Unknown until the gateway has said which service it uses.
      bypass: r.kind === 'external' && mine !== null && !mine.servers.includes(r.ip) && !mine.providers.includes(r.provider),
      expected: agreed.has(`${r.device} dns:${r.provider}`),
    })),
  };
}

// One line per device and service, which is how bypasses are shown and alerted on.
export function bypasses(db: Db, since: number, device: string | null = null) {
  const { chosen, rows } = dnsUse(db, since, device), out = new Map<string, any>();
  for (const r of rows) {
    if (!r.bypass) continue;
    const key = `${r.device} ${r.provider}`, b = out.get(key) ?? { device: r.device, name: r.name, provider: r.provider, types: [], ips: [], flows: 0, blocked: 0, first: r.first, last: 0, expected: r.expected };
    if (!b.types.includes(r.type)) b.types.push(r.type);
    if (!b.ips.includes(r.ip)) b.ips.push(r.ip);
    b.flows += r.flows; b.blocked += r.blocked; b.first = Math.min(b.first, r.first); b.last = Math.max(b.last, r.last);
    out.set(key, b);
  }
  for (const b of out.values()) b.types.sort().reverse(); // plain first
  return { chosen, rows, bypass: [...out.values()].sort((a, b) => Number(a.expected) - Number(b.expected) || b.flows - a.flows) };
}

// Alerts once per device and service: a speaker with a fixed DNS server would otherwise alert for ever.
export function checkDns(db: Db, now = Date.now()) {
  const save = db.prepare(`INSERT OR IGNORE INTO alerts (id, time, kind, severity, title, detail, device, signals) VALUES (?, ?, 'dns', 'warning', ?, ?, ?, ?)`);
  const { chosen, bypass } = bypasses(db, now - 7 * DAY);
  for (const b of bypass) {
    const allowed = b.flows - b.blocked;
    if (b.expected || !allowed) continue; // blocked attempts didn't bypass anything
    const known = b.provider !== b.ips[0];
    const mine = chosen!.providers.join(' or ') || 'your gateway';
    const text = b.provider === RELAY ? `${allowed.toLocaleString('en')} ${allowed === 1 ? 'connection' : 'connections'} through iCloud Private Relay, which hides lookups and websites from ${mine} and this dashboard` : `${allowed.toLocaleString('en')} ${b.types.map((t: string) => t.toLowerCase().replace(/do([th])/, (_, x) => `Do${x.toUpperCase()}`)).join(' and ')} DNS ${allowed === 1 ? 'connection' : 'connections'} to ${known ? `${b.provider} (${b.ips.slice(0, 3).join(', ')})` : `an unrecognised server (${b.provider})`} instead of ${mine}`;
    save.run(`dns:${b.device}:${b.provider}`, b.last, `${b.name} is bypassing your DNS`, text, b.device, JSON.stringify([{ key: `dns:${b.provider}`, value: 1, weight: 2, text }]));
  }
}
