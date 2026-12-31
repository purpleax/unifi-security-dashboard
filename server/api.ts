import type { Db } from './db.ts';
import { getMeta } from './db.ts';
import { resolverName } from './flow.ts';
import { behaviour, profile } from './behaviour.ts';
import { inbound } from './inbound.ts';
import { backfilling, liveSince, sources } from './collector.ts';

const HOUR = 3_600_000;
export const RANGES: Record<string, number> = { '1h': HOUR, '24h': 24 * HOUR, '7d': 168 * HOUR, '30d': 720 * HOUR, '1y': 8760 * HOUR };
const GROUPS: Record<string, string> = {
  site: 'coalesce(f.site, n.site, f.remote_ip)', domain: 'coalesce(f.domain, n.domain, f.remote_ip)',
  ip: 'f.remote_ip', country: "coalesce(f.country, '??')", app: "coalesce(a.name, 'Unidentified')",
};
const FROM = 'FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN apps a ON a.id = f.app LEFT JOIN devices d ON d.mac = f.device';
const NAME = "coalesce(d.name, f.device_name)";
// Only what the device's own traffic did, not attempts from outside.
const OUTBOUND = "f.kind = 'external' AND f.direction <> 'incoming'";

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

  switch (path) {
    case '/api/status': {
      const wan = one('SELECT * FROM wan ORDER BY time DESC LIMIT 1') ?? null;
      return {
        now, wan, sources, backfilling, flowsUntil: Number(getMeta(db, 'flows_until') ?? 0), oldest: one('SELECT min(time) t FROM flows').t,
        alerts: all('SELECT * FROM alerts WHERE dismissed = 0 ORDER BY time DESC LIMIT 100'),
        devices: all(`SELECT device id, ${NAME} name FROM (SELECT DISTINCT device, device_name FROM flows WHERE time >= ?) f LEFT JOIN devices d ON d.mac = f.device
          GROUP BY device ORDER BY name COLLATE NOCASE`, now - RANGES['30d']!),
      };
    }
    case '/api/overview': {
      const step = [60_000, 300_000, 900_000, HOUR, 6 * HOUR, 24 * HOUR, 168 * HOUR].find((s) => span / s <= 72)!;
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
          min(f.domain IS NULL AND n.domain IS NOT NULL) inferred, min(f.country) country
        ${FROM} WHERE ${where} AND ${OUTBOUND} GROUP BY f.device, dest`, ...base);
      return { links };
    }
    case '/api/live': {
      const names = db.prepare('SELECT domain FROM ip_names WHERE ip = ?');
      const label = db.prepare('SELECT name FROM devices WHERE mac = ?');
      const { seq, rows } = liveSince(Number(q.get('after')) || 0);
      return {
        seq, home: JSON.parse(getMeta(db, 'home') ?? 'null'),
        rows: rows.map((r) => ({
          seq: r.seq, time: r.time, device: r.device, name: (label.get(r.device) as any)?.name ?? r.device_name, ip: r.remote_ip,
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
        ips: all(`SELECT f.remote_ip ip, coalesce(f.domain, n.domain) domain, f.domain IS NULL AND n.domain IS NOT NULL inferred, f.country,
          group_concat(DISTINCT f.protocol || '/' || coalesce(f.port, '-')) ports, sum(f.count) flows, sum(f.bytes) bytes, max(f.time) last
          ${cond} GROUP BY f.remote_ip, 2 ORDER BY flows DESC LIMIT 100`, ...p),
        devices: all(`SELECT f.device id, ${NAME} name, sum(f.count) flows, sum(f.bytes) bytes, min(f.time) first, max(f.time) last ${cond} GROUP BY f.device ORDER BY flows DESC`, ...p),
      };
    }
    case '/api/dns':
      return { rows: all(`SELECT f.device, ${NAME} name, f.remote_ip ip, coalesce(f.domain, n.domain) domain, f.kind,
          CASE f.port WHEN 853 THEN 'Encrypted (DoT)' ELSE 'Plain' END type, sum(f.count) flows, max(f.time) last,
          sum(CASE WHEN f.action = 'blocked' THEN f.count ELSE 0 END) blocked
        ${FROM} WHERE ${where} AND f.port IN (53, 853) AND f.direction <> 'incoming' GROUP BY f.device, f.remote_ip, type ORDER BY name COLLATE NOCASE, flows DESC`, ...base).map((r) => ({ ...r, provider: resolverName(r.ip) })) };
    case '/api/new': {
      // Only for devices we had already been watching, or everything would count as new.
      return { rows: all(`SELECT c.device, coalesce(d.name, c.device) name, c.dest, c.first, c.last FROM contacts c LEFT JOIN devices d ON d.mac = c.device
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
    case '/api/inbound': return inbound(db, since, device);
    case '/api/security': {
      const blocked = `${FROM} WHERE ${where} AND f.action = 'blocked'`;
      const count = 'sum(f.count) flows, max(f.time) last';
      return {
        policies: all(`SELECT coalesce(f.policy, 'Unnamed rule') label, ${count} ${blocked} GROUP BY 1 ORDER BY flows DESC LIMIT 10`, ...base),
        sources: all(`SELECT f.remote_ip label, min(f.country) country, ${count} ${blocked} AND f.direction = 'incoming' GROUP BY 1 ORDER BY flows DESC LIMIT 10`, ...base),
        targets: all(`SELECT f.device id, ${NAME} label, group_concat(DISTINCT f.port) ports, ${count} ${blocked} AND f.direction = 'incoming' GROUP BY f.device ORDER BY flows DESC LIMIT 10`, ...base),
        outbound: all(`SELECT f.device id, ${NAME} label, group_concat(DISTINCT f.policy) policies, ${count} ${blocked} AND f.direction <> 'incoming' GROUP BY f.device ORDER BY flows DESC LIMIT 10`, ...base),
        threats: all(`SELECT f.time, f.direction, f.device, ${NAME} name, f.remote_ip ip, coalesce(f.domain, n.domain) domain, f.country, f.port, f.policy, f.threat, f.threat_category, f.risk, f.action
          ${FROM} WHERE ${where} AND (f.threat IS NOT NULL OR f.risk IN ('medium', 'high')) ORDER BY f.time DESC LIMIT 200`, ...base),
      };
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
        const fields = [NAME, 'f.device_ip', 'f.remote_ip', 'f.remote_name', 'coalesce(f.domain, n.domain)', 'f.country', 'f.service', 'a.name', 'f.policy', 'f.threat', 'f.port'];
        cond.push(`(${fields.map((c) => `${c} LIKE ? ESCAPE '\\'`).join(' OR ')})`);
        p.push(...fields.map(() => like));
      }
      const before = Number(q.get('before'));
      if (before) { cond.push('f.time < ?'); p.push(before); }
      return { rows: all(`SELECT f.id, f.time, f.kind, f.direction, f.action, f.risk, f.protocol, f.port, f.service, f.device, ${NAME} name, f.device_ip, f.remote_ip, f.remote_name,
          coalesce(f.domain, n.domain) domain, f.domain IS NULL AND n.domain IS NOT NULL inferred, f.country, a.name app, f.bytes, f.up, f.count, f.policy, f.threat
        ${FROM} WHERE ${cond.join(' AND ')} ORDER BY f.time DESC LIMIT 200`, ...p) };
    }
  }
  return undefined;
}
