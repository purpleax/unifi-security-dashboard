import type { Db } from './db.ts';
import { getMeta } from './db.ts';
import { resolverName } from './flow.ts';
import { behaviour, profile } from './behaviour.ts';
import { checkins } from './checkins.ts';
import { bypasses } from './dns.ts';
import { ownerOf } from './owners.ts';
import { listedOn, listedSeen, LISTS, REACHED } from './threatlists.ts';
import { findPeers, PEERS } from './peers.ts';
import { outsideScans, scanFilter } from './scans.ts';
import { inbound } from './inbound.ts';
import { PLACE, SPANS, timeline } from './timeline.ts';
import { attemptFilter, trends } from './trends.ts';
import { weekly } from './weekly.ts';
import { backfilling, liveSince, sources } from './collector.ts';

const HOUR = 3_600_000;
export const RANGES: Record<string, number> = { '1h': HOUR, '24h': 24 * HOUR, '7d': 168 * HOUR, '14d': 336 * HOUR, '30d': 720 * HOUR, '1y': 8760 * HOUR };
const GROUPS: Record<string, string> = {
  site: 'coalesce(f.site, n.site, f.remote_ip)', domain: 'coalesce(f.domain, n.domain, f.remote_ip)',
  ip: 'f.remote_ip', owner: "coalesce(ip_owner(f.remote_ip), 'Unknown')", country: "coalesce(f.country, '??')", app: "coalesce(a.name, 'Unidentified')",
};
const FROM = 'FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN apps a ON a.id = f.app LEFT JOIN devices d ON d.mac = f.device';
const NAME = "coalesce(d.name, f.device_name)";
// Only what the device's own traffic did, not attempts from outside.
const OUTBOUND = "f.kind = 'external' AND f.direction <> 'incoming'";

// Every open page asks for this list every few seconds, and it hardly changes.
const deviceLists = new WeakMap<Db, { at: number; rows: any[] }>();

export class BadRequest extends Error {}

export function api(db: Db, path: string, q: URLSearchParams, now = Date.now()): unknown {
  const pick = <T extends string>(name: string, allowed: readonly T[], fallback: T): T => {
    const v = q.get(name) ?? fallback;
    if (!allowed.includes(v as T)) throw new BadRequest(`Unknown ${name}`);
    return v as T;
  };
  const all = (sql: string, ...p: (string | number)[]) => db.prepare(sql).all(...p) as any[];
  const one = (sql: string, ...p: (string | number)[]) => db.prepare(sql).get(...p) as any;
  const span = RANGES[pick('range', Object.keys(RANGES), '24h')]!;
  const since = now - span;
  const device = q.get('device') || null;
  // Every query below starts with these two conditions.
  const where = `f.time >= ?${device ? ' AND f.device = ?' : ''}`;
  const base: (string | number)[] = device ? [since, device] : [since];

  const recentDevices = (load: () => any[]) => {
    const kept = deviceLists.get(db);
    if (kept && Math.abs(now - kept.at) < 60_000) return kept.rows;
    const rows = load();
    deviceLists.set(db, { at: now, rows });
    return rows;
  };
  const stepFor = () => [60_000, 300_000, 900_000, HOUR, 6 * HOUR, 24 * HOUR, 168 * HOUR].find((s) => span / s <= 72)!;

  switch (path) {
    case '/api/status': {
      const wan = one('SELECT * FROM wan ORDER BY time DESC LIMIT 1') ?? null;
      return {
        now, wan, sources, backfilling, flowsUntil: Number(getMeta(db, 'flows_until') ?? 0), oldest: one('SELECT min(time) t FROM flows').t,
        alerts: all('SELECT * FROM alerts WHERE dismissed = 0 ORDER BY time DESC LIMIT 100'),
        devices: recentDevices(() => all(`WITH RECURSIVE ids (seen) AS (SELECT min(device) FROM flows UNION ALL SELECT (SELECT min(f.device) FROM flows f WHERE f.device > ids.seen) FROM ids WHERE ids.seen IS NOT NULL)
          SELECT ids.seen id, coalesce(d.name, (SELECT f.device_name FROM flows f WHERE f.device = ids.seen ORDER BY f.time DESC LIMIT 1)) name FROM ids LEFT JOIN devices d ON d.mac = ids.seen
          WHERE ids.seen IS NOT NULL AND (SELECT max(f.time) FROM flows f WHERE f.device = ids.seen) >= ? ORDER BY name COLLATE NOCASE`, now - RANGES['30d']!)),
      };
    }
    case '/api/overview': {
      const step = stepFor();
      return {
        step, since,
        totals: one(`SELECT coalesce(sum(CASE WHEN ${OUTBOUND} AND f.action <> 'blocked' THEN f.count END), 0) connections,
          coalesce(sum(CASE WHEN f.action = 'blocked' THEN f.count END), 0) blocked,
          count(DISTINCT CASE WHEN ${OUTBOUND} THEN ${GROUPS.site} END) destinations,
          count(DISTINCT CASE WHEN ${OUTBOUND} THEN f.country END) countries,
          count(DISTINCT CASE WHEN ${OUTBOUND} THEN f.device END) devices ${FROM} WHERE ${where}`, ...base),
        series: all(`SELECT f.time / ${step} * ${step} t, coalesce(sum(CASE WHEN ${OUTBOUND} AND f.action <> 'blocked' THEN f.count END), 0) allowed,
          coalesce(sum(CASE WHEN f.action = 'blocked' THEN f.count END), 0) blocked FROM flows f WHERE ${where} GROUP BY 1 ORDER BY 1`, ...base),
        latency: all(`SELECT time / ${step} * ${step} t, avg(latency) ms, sum(status NOT IN ('ok', 'unreachable')) bad FROM wan WHERE time >= ? GROUP BY 1 ORDER BY 1`, since),
      };
    }
    case '/api/map': {
      const key = GROUPS[pick('group', Object.keys(GROUPS), 'site')]!;
      const links = all(`SELECT f.device, ${NAME} name, ${key} dest, sum(f.count) flows, sum(f.bytes) bytes,
          sum(CASE WHEN f.action = 'blocked' THEN f.count ELSE 0 END) blocked, count(DISTINCT f.remote_ip) ips, max(f.time) last,
          min(f.domain IS NULL AND n.domain IS NOT NULL) inferred
        ${FROM} WHERE ${where} AND ${OUTBOUND} GROUP BY f.device, dest`, ...base);
      // One name can be served from several countries and networks: name the one with the most connections.
      const main = (column: string) => {
        const found = new Map<string, { name: string; count: number }>();
        for (const r of all(`SELECT ${key} dest, ${column} label ${FROM} WHERE ${where} AND ${OUTBOUND} AND ${column} IS NOT NULL
            GROUP BY dest, label ORDER BY sum(f.count) DESC, label`, ...base)) {
          const seen = found.get(r.dest);
          if (seen) seen.count++; else found.set(r.dest, { name: r.label, count: 1 });
        }
        return found;
      };
      const places = main('f.country'), owners = main('ip_owner(f.remote_ip)');
      return { links: links.map((l) => {
        const place = places.get(l.dest), owner = owners.get(l.dest);
        return { ...l, country: place?.name ?? null, countries: place?.count ?? 0, owner: owner?.name ?? null, owners: owner?.count ?? 0 };
      }) };
    }
    case '/api/live': {
      const names = db.prepare('SELECT domain FROM ip_names WHERE ip = ?');
      const label = db.prepare('SELECT name FROM devices WHERE mac = ?');
      const { seq, rows } = liveSince(Number(q.get('after')) || 0);
      return {
        seq, home: JSON.parse(getMeta(db, 'home') ?? 'null'),
        rows: rows.map((r) => ({
          listed: listedOn(r.remote_ip, r.domain ?? (names.get(r.remote_ip) as any)?.domain ?? null),
          seq: r.seq, time: r.time, device: r.device, name: (label.get(r.device) as any)?.name ?? r.device_name, ip: r.remote_ip, owner: ownerOf(r.remote_ip),
          domain: r.domain ?? resolverName(r.remote_ip) ?? (names.get(r.remote_ip) as any)?.domain ?? null, inferred: !r.domain && !resolverName(r.remote_ip), country: r.country,
          direction: r.direction, action: r.action, protocol: r.protocol, port: r.port, bytes: r.bytes,
        })),
      };
    }
    case '/api/destination': {
      const key = GROUPS[pick('group', Object.keys(GROUPS), 'site')]!, dest = q.get('dest') ?? '';
      const p = [...base, dest];
      const cond = `${FROM} WHERE ${where} AND ${OUTBOUND} AND ${key} = ?`;
      return {
        ips: all(`SELECT f.remote_ip ip, ip_owner(f.remote_ip) owner, listed(f.remote_ip, coalesce(f.domain, n.domain)) listed, coalesce(f.domain, n.domain) domain, f.domain IS NULL AND n.domain IS NOT NULL inferred, f.country,
          group_concat(DISTINCT f.protocol || '/' || coalesce(f.port, '-')) ports, sum(f.count) flows, sum(f.bytes) bytes, max(f.time) last
          ${cond} GROUP BY f.remote_ip, 2 ORDER BY flows DESC LIMIT 100`, ...p),
        devices: all(`SELECT f.device id, ${NAME} name, sum(f.count) flows, sum(f.bytes) bytes, min(f.time) first, max(f.time) last ${cond} GROUP BY f.device ORDER BY flows DESC`, ...p),
      };
    }
    case '/api/checkins': return checkins(db, device, now);
    case '/api/dns': return bypasses(db, since, device);
    case '/api/new': {
      // Only for devices we had already been watching, or everything would count as new.
      return { rows: all(`SELECT c.device, coalesce(d.name, c.device) name, c.dest, ip_owner(c.dest) owner, c.first, c.last FROM contacts c LEFT JOIN devices d ON d.mac = c.device
        WHERE c.first >= ? ${device ? 'AND c.device = ?' : ''} AND c.first > (SELECT min(first) FROM contacts x WHERE x.device = c.device) + ${24 * HOUR}
        ORDER BY c.first DESC LIMIT 200`, ...base) };
    }
    case '/api/devices':
      return { rows: all(`SELECT d.mac id, d.name, d.ip, d.network, d.vendor, d.first_seen, d.last_seen, d.online,
          coalesce(t.flows, 0) flows, coalesce(t.bytes, 0) bytes, t.up, coalesce(t.dests, 0) dests, coalesce(t.countries, 0) countries, coalesce(t.blocked, 0) blocked
        FROM devices d LEFT JOIN (SELECT f.device, sum(f.count) flows, sum(f.bytes) bytes, sum(f.up) up, count(DISTINCT ${GROUPS.site}) dests,
          count(DISTINCT f.country) countries, sum(CASE WHEN f.action = 'blocked' THEN f.count ELSE 0 END) blocked
          ${FROM} WHERE f.time >= ? AND ${OUTBOUND} GROUP BY f.device) t ON t.device = d.mac ORDER BY d.online DESC, flows DESC`, since) };
    case '/api/behaviour': return behaviour(db, now);
    case '/api/profile': {
      if (!device) throw new BadRequest('Choose a device');
      return profile(db, device, now);
    }
    case '/api/uploads': {
      // Both directions count: a device can push data out, or be asked for it from outside.
      const sent = `${where} AND f.kind = 'external' AND f.action <> 'blocked' AND f.up IS NOT NULL`, step = stepFor();
      // One name can be served from several countries: name the one behind the largest upload.
      const COUNTRY = "nullif(substr(max(printf('%020d', f.up) || coalesce(f.country, '')), 21), '') country, count(DISTINCT f.country) countries";
      const OWNER = 'CASE WHEN max(coalesce(f.site, n.site)) IS NULL THEN max(ip_owner(f.remote_ip)) END owner'; // only for bare addresses
      const sums = 'sum(f.up) up, sum(f.bytes - f.up) down, sum(f.count) flows, max(f.time) last';
      return {
        step, since, complete: Number(getMeta(db, 'uploads_since') ?? 0),
        totals: one(`SELECT coalesce(sum(f.up), 0) up, coalesce(sum(f.bytes - f.up), 0) down, coalesce(sum(CASE WHEN f.direction = 'incoming' THEN f.up END), 0) asked FROM flows f WHERE ${sent}`, ...base),
        // Older records have a total but no separate figure for what was sent.
        unknown: one(`SELECT count(*) n FROM flows f WHERE ${where} AND f.kind = 'external' AND f.action <> 'blocked' AND f.up IS NULL`, ...base).n,
        series: all(`SELECT f.time / ${step} * ${step} t, sum(f.up) up FROM flows f WHERE ${sent} GROUP BY 1 ORDER BY 1`, ...base),
        devices: all(`SELECT f.device id, ${NAME} name, ${sums}, count(DISTINCT ${GROUPS.site}) dests ${FROM} WHERE ${sent} GROUP BY f.device HAVING up > 0 ORDER BY up DESC`, ...base),
        destinations: all(`SELECT ${GROUPS.site} dest, ${sums}, count(DISTINCT f.device) devices, ${COUNTRY}, ${OWNER} ${FROM} WHERE ${sent} GROUP BY dest HAVING up > 0 ORDER BY up DESC LIMIT 12`, ...base),
        pairs: all(`SELECT f.device, ${NAME} name, ${GROUPS.site} dest, ${sums}, ${COUNTRY}, ${OWNER}, max(f.direction = 'incoming') asked
          ${FROM} WHERE ${sent} GROUP BY f.device, dest HAVING up > 0 ORDER BY up DESC LIMIT 100`, ...base),
        largest: all(`SELECT f.id, f.time, f.duration, f.device, ${NAME} name, f.remote_ip ip, ip_owner(f.remote_ip) owner, listed(f.remote_ip, coalesce(f.domain, n.domain)) listed, coalesce(f.domain, n.domain) domain, f.domain IS NULL AND n.domain IS NOT NULL inferred, f.country, f.direction,
          f.protocol, f.port, a.name app, f.up ${FROM} WHERE ${sent} AND f.up >= 1000000 ORDER BY f.up DESC LIMIT 20`, ...base),
      };
    }
    case '/api/inbound': return inbound(db, since, device);
    case '/api/security': {
      const blocked = `${FROM} WHERE ${where} AND f.action = 'blocked'`;
      const count = 'sum(f.count) flows, max(f.time) last';
      return {
        listed: listedSeen(db, since, device), scans: outsideScans(db, since, device), peers: findPeers(db, since, now, device),
        policies: all(`SELECT coalesce(f.policy, 'Unnamed rule') label, ${count} ${blocked} GROUP BY 1 ORDER BY flows DESC LIMIT 10`, ...base),
        sources: all(`SELECT f.remote_ip label, ip_owner(f.remote_ip) owner, min(f.country) country, ${count} ${blocked} AND f.direction = 'incoming' GROUP BY 1 ORDER BY flows DESC LIMIT 10`, ...base),
        targets: all(`SELECT f.device id, ${NAME} label, group_concat(DISTINCT f.port) ports, ${count} ${blocked} AND f.direction = 'incoming' GROUP BY f.device ORDER BY flows DESC LIMIT 10`, ...base),
        outbound: all(`SELECT f.device id, ${NAME} label, group_concat(DISTINCT f.policy) policies, ${count} ${blocked} AND f.direction <> 'incoming' GROUP BY f.device ORDER BY flows DESC LIMIT 10`, ...base),
        threats: all(`SELECT f.id, f.time, f.direction, f.device, ${NAME} name, f.remote_ip ip, ip_owner(f.remote_ip) owner, listed(f.remote_ip, coalesce(f.domain, n.domain)) listed, coalesce(f.domain, n.domain) domain, f.country, f.port, f.policy, f.threat, f.threat_category, f.risk, f.action
          ${FROM} WHERE ${where} AND (f.threat IS NOT NULL OR f.risk IN ('medium', 'high')) ORDER BY f.time DESC LIMIT 200`, ...base),
      };
    }
    case '/api/timeline': {
      const found = timeline(db, { flow: q.get('flow'), alert: q.get('alert'), device, ip: q.get('ip'), at: Number(q.get('at')) || undefined, day: Number(q.get('day')) || undefined, key: q.get('key') },
        Number(pick('mins', SPANS.map(String), '15')), q.get('home') === '1', now);
      if (!found) throw new BadRequest('This event is no longer in the history');
      return found;
    }
    case '/api/trends': return trends(db, since, now, device);
    case '/api/weekly': {
      const week = q.get('week');
      if (week && !(Number(week) > 0 && Number(week) <= now)) throw new BadRequest('Unknown week');
      return weekly(db, week ? Number(week) : null, now);
    }
    case '/api/flows': {
      const cond = [where], p = [...base];
      const action = pick('action', ['all', 'allowed', 'blocked'], 'all');
      const kind = pick('kind', ['all', 'external', 'incoming', 'outgoing', 'local', 'gateway', 'multicast'], 'all');
      if (action !== 'all') { cond.push(`f.action ${action === 'blocked' ? '=' : '<>'} 'blocked'`); }
      if (kind === 'incoming') cond.push("f.direction = 'incoming'");
      else if (kind === 'outgoing') cond.push("f.direction <> 'incoming'"); // everything your devices started, inside or out
      else if (kind === 'external') cond.push(OUTBOUND);
      else if (kind !== 'all') { cond.push("f.kind = ? AND f.direction <> 'incoming'"); p.push(kind); }
      const search = q.get('q')?.trim();
      if (search) {
        const like = `%${search.replace(/[\\%_]/g, '\\$&')}%`;
        const fields = [NAME, 'f.device_ip', 'f.remote_ip', 'f.remote_name', 'coalesce(f.domain, n.domain)', 'f.country', 'f.service', 'a.name', 'f.policy', 'f.threat', 'f.port', 'ip_owner(f.remote_ip)'];
        cond.push(`(${fields.map((c) => `${c} LIKE ? ESCAPE '\\'`).join(' OR ')})`);
        p.push(...fields.map(() => like));
      }
      const dns = q.get('dns');
      if (dns) { cond.push("f.kind = 'external' AND f.direction <> 'incoming' AND f.port IN (53, 853, 443) AND dns_provider(f.remote_ip, f.port, f.domain) = ?"); p.push(dns); }
      const listed = pick('listed', ['', ...LISTS.map((l) => l.name)], '');
      if (listed) { cond.push(`${REACHED} AND listed(f.remote_ip, f.domain) = ?`); p.push(listed); }
      const scan = q.get('scan');
      if (scan) {
        const only = scanFilter(scan);
        if (!only) throw new BadRequest('Unknown scan');
        cond.push(only.cond); p.push(only.value);
      }
      if (q.get('peers')) cond.push(PEERS);
      const attempt = q.get('attempt');
      if (attempt) {
        const only = attemptFilter(attempt);
        if (!only) throw new BadRequest('Unknown attempt');
        cond.push(only.cond); p.push(...only.values);
      }
      const place = q.get('place');
      if (place) { cond.push(`${PLACE} = ?`); p.push(place); }
      const from = Number(q.get('from'));
      if (from) { cond.push('f.time >= ?'); p.push(from); }
      const before = Number(q.get('before'));
      if (before) { cond.push('f.time < ?'); p.push(before); }
      return { rows: all(`SELECT f.id, f.time, f.kind, f.direction, f.action, f.risk, f.protocol, f.port, f.service, f.device, ${NAME} name, f.device_ip, f.remote_ip, ip_owner(f.remote_ip) owner, listed(f.remote_ip, coalesce(f.domain, n.domain)) listed, f.remote_name,
          coalesce(f.domain, n.domain) domain, f.domain IS NULL AND n.domain IS NOT NULL inferred, f.country, a.name app, f.bytes, f.up, f.count, f.policy, f.threat
        ${FROM} WHERE ${cond.join(' AND ')} ORDER BY f.time DESC LIMIT 200`, ...p) };
    }
  }
  return undefined;
}
