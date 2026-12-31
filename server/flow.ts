// Turns a raw gateway flow into one row seen from the local device's side.
export type Kind = 'external' | 'local' | 'gateway' | 'multicast';

export interface Flow {
  id: string; time: number; duration: number; count: number;
  kind: Kind; direction: string; action: string; risk: string;
  protocol: string; port: number | null; service: string | null;
  device: string; device_name: string; device_ip: string | null; device_network: string | null;
  remote_ip: string; remote_name: string | null; domain: string | null; site: string | null; country: string | null;
  app: number | null; bytes: number; up: number | null;
  policy: string | null; policy_type: string | null; threat: string | null; threat_category: string | null;
}

export const isPrivate = (ip: string) =>
  /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|127\.)/.test(ip) || /^(f[cd]|fe80:)/i.test(ip);
const isMulticast = (ip: string) => /^(22[4-9]|23\d)\./.test(ip) || /\.255$/.test(ip) && (isPrivate(ip) || ip === '255.255.255.255') || /^ff/i.test(ip);

// Good-enough registrable domain without shipping the full public suffix list.
const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'ac', 'gov', 'edu', 'ne', 'or', 'go']);
export function siteOf(domain: string): string {
  const parts = domain.toLowerCase().replace(/\.$/, '').split('.');
  const n = parts.length > 2 && parts.at(-1)!.length === 2 && SECOND_LEVEL.has(parts.at(-2)!) ? 3 : 2;
  return parts.slice(-n).join('.');
}

const nameOf = (side: any): string | null => side?.client_name || side?.host_name || side?.device_name || null;

export function toRow(f: any): Flow | null {
  const s = f?.source, d = f?.destination;
  if (!f?.id || !s?.ip || !d?.ip || typeof f.time !== 'number') return null;

  // The gateway and other UniFi kit making its own connections is out of scope.
  // Blocked attempts are always kept.
  if (s.device_name && f.action !== 'blocked') return null;

  const incoming = f.direction === 'incoming' || (!isPrivate(s.ip) && isPrivate(d.ip));
  const [local, remote] = incoming ? [d, s] : [s, d];
  const kind: Kind = isMulticast(d.ip) ? 'multicast'
    : !isPrivate(remote.ip) ? (remote.device_name ? 'gateway' : 'external')
    : remote.device_name ? 'gateway' : 'local';
  const domain = incoming ? null : d.domains?.[0]?.toLowerCase() || null;
  const policy = f.policies?.[0];
  return {
    id: f.id, time: f.time, duration: f.duration_milliseconds ?? 0, count: f.count ?? 1,
    kind, direction: incoming ? 'incoming' : f.direction ?? 'unknown', action: f.action ?? 'unknown', risk: f.risk ?? 'unknown',
    protocol: f.protocol ?? '', port: d.port ?? null, service: f.service && f.service !== 'OTHER' ? f.service : null,
    device: local.device_name ? 'gateway' : local.mac ?? local.ip,
    device_name: local.device_name ? 'Gateway' : nameOf(local) ?? local.ip,
    device_ip: local.ip, device_network: local.network_name ?? null,
    remote_ip: remote.ip, remote_name: nameOf(remote), domain, site: domain && siteOf(domain), country: remote.region ?? null,
    app: f.application ? f.application.cat * 65536 + f.application.app : null,
    bytes: f.traffic_data?.bytes_total ?? 0,
    // Sent by the local device. The gateway counts from the side that started the connection.
    up: (incoming ? f.traffic_data?.bytes_rx : f.traffic_data?.bytes_tx) ?? null,
    policy: policy?.name ?? null, policy_type: policy?.type ?? null,
    threat: f.ips?.signature || null, threat_category: f.ips?.category_name || null,
  };
}

// "Blocked {SRC_IP}" + parameters -> "Blocked 1.2.3.4"
export const fillTemplate = (text: string, params: Record<string, any> = {}) =>
  text.replace(/\{(\w+)\}/g, (_, k) => params[k]?.name ?? params[k]?.hostname ?? params[k]?.ip ?? params[k]?.id ?? k);

// Public DNS services, by address prefix. Names learned from traffic are misleading for these.
const RESOLVERS: [string, string][] = [
  ['8.8.8.8', 'Google DNS'], ['8.8.4.4', 'Google DNS'], ['2001:4860:4860:', 'Google DNS'], ['1.1.1.', 'Cloudflare DNS'], ['1.0.0.', 'Cloudflare DNS'],
  ['2606:4700:4700:', 'Cloudflare DNS'], ['9.9.9.', 'Quad9'], ['149.112.112.', 'Quad9'], ['208.67.222.', 'OpenDNS'], ['208.67.220.', 'OpenDNS'],
  ['76.76.2.', 'Control D'], ['76.76.10.', 'Control D'], ['2606:1a40:', 'Control D'], ['94.140.14.', 'AdGuard DNS'], ['94.140.15.', 'AdGuard DNS'], ['45.90.28.', 'NextDNS'], ['45.90.30.', 'NextDNS'],
  ['2620:fe:', 'Quad9'], ['2a10:50c0:', 'AdGuard DNS'], ['2a07:a8c0:', 'NextDNS'], ['2a07:a8c1:', 'NextDNS'],
];
export const resolverName = (ip: string) => RESOLVERS.find(([prefix]) => ip.startsWith(prefix))?.[1] ?? null;
