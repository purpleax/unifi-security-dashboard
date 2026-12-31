import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { dnsProvider } from './dns.ts';
import { resolverName, type Flow } from './flow.ts';
import { ownerOf } from './owners.ts';
import { listedOn } from './threatlists.ts';

export const FLOW_COLUMNS = ['id', 'time', 'duration', 'count', 'kind', 'direction', 'action', 'risk', 'protocol', 'port', 'service',
  'device', 'device_name', 'device_ip', 'device_network', 'remote_ip', 'remote_name', 'domain', 'site', 'country', 'app', 'bytes', 'up',
  'policy', 'policy_type', 'threat', 'threat_category'] as const satisfies readonly (keyof Flow)[];

export function openDb(dir: string) {
  if (dir !== ':memory:') mkdirSync(dir, { recursive: true });
  const db = new DatabaseSync(dir === ':memory:' ? dir : join(dir, 'history.db'));
  db.exec(`
    PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS flows (
      id TEXT PRIMARY KEY, time INTEGER NOT NULL, duration INTEGER, count INTEGER, kind TEXT, direction TEXT, action TEXT, risk TEXT,
      protocol TEXT, port INTEGER, service TEXT, device TEXT, device_name TEXT, device_ip TEXT, device_network TEXT,
      remote_ip TEXT, remote_name TEXT, domain TEXT, site TEXT, country TEXT, app INTEGER, bytes INTEGER,
      policy TEXT, policy_type TEXT, threat TEXT, threat_category TEXT, up INTEGER) WITHOUT ROWID;
    CREATE INDEX IF NOT EXISTS flows_time ON flows (time);
    CREATE INDEX IF NOT EXISTS flows_device ON flows (device, time);
    CREATE INDEX IF NOT EXISTS flows_remote ON flows (remote_ip, time);
    -- Domains learned for an IP from flows that did carry one.
    CREATE TABLE IF NOT EXISTS ip_names (ip TEXT PRIMARY KEY, domain TEXT, site TEXT, seen INTEGER);
    -- First time each device was seen contacting each destination.
    CREATE TABLE IF NOT EXISTS contacts (device TEXT, dest TEXT, first INTEGER, last INTEGER, PRIMARY KEY (device, dest)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS devices (
      mac TEXT PRIMARY KEY, name TEXT, ip TEXT, network TEXT, vendor TEXT, first_seen INTEGER, last_seen INTEGER, online INTEGER);
    CREATE TABLE IF NOT EXISTS wan (time INTEGER PRIMARY KEY, status TEXT, latency REAL, availability REAL, isp TEXT);
    CREATE TABLE IF NOT EXISTS alerts (
      id TEXT PRIMARY KEY, time INTEGER, kind TEXT, severity TEXT, title TEXT, detail TEXT, dismissed INTEGER DEFAULT 0, -- when, or 0
      device TEXT, signals TEXT);
    -- Behaviour the user has said is normal for a device.
    CREATE TABLE IF NOT EXISTS expected (device TEXT, key TEXT, value REAL, added INTEGER, PRIMARY KEY (device, key)) WITHOUT ROWID;
    -- Devices found contacting the same place at steady intervals.
    CREATE TABLE IF NOT EXISTS checkins (
      device TEXT, dest TEXT, ip TEXT, ports TEXT, country TEXT, listed TEXT, every INTEGER, contacts INTEGER, regular REAL, lasted INTEGER, sent INTEGER, blocked REAL,
      first INTEGER, last INTEGER, new INTEGER, warned INTEGER, PRIMARY KEY (device, dest)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS apps (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
  `);
  db.function('ip_owner', (ip) => ownerOf(String(ip)));
  db.function('listed', (ip, name) => listedOn(String(ip), name === null ? null : String(name)));
  db.function('dns_provider', { deterministic: true }, (ip, port, domain) => dnsProvider(String(ip), port === null ? null : Number(port), domain === null ? null : String(domain)));
  // Databases made before uploads and behaviour alerts were added.
  const has = (table: string, column: string) => (db.prepare(`PRAGMA table_info(${table})`).all() as any[]).some((c) => c.name === column);
  if (!has('flows', 'up')) db.exec('ALTER TABLE flows ADD COLUMN up INTEGER');
  if (!has('alerts', 'device')) db.exec('ALTER TABLE alerts ADD COLUMN device TEXT; ALTER TABLE alerts ADD COLUMN signals TEXT');
  // Threat alerts made before alerts recorded their device still carry it in their id.
  db.exec("UPDATE alerts SET device = substr(id, 8, 17) WHERE kind = 'threat' AND device IS NULL AND id GLOB 'threat:??:??:??:??:??:??:*'");
  if (getMeta(db, 'uploads_since') === undefined) setMeta(db, 'uploads_since', Date.now());
  return db;
}
export type Db = ReturnType<typeof openDb>;

export function transaction<T>(db: Db, work: () => T): T {
  db.exec('BEGIN');
  try { const out = work(); db.exec('COMMIT'); return out; } catch (e) { db.exec('ROLLBACK'); throw e; }
}

// Returns the rows that weren't already stored.
export function saveFlows(db: Db, rows: Flow[]): Flow[] {
  const fresh: Flow[] = [];
  const exists = db.prepare('SELECT 1 FROM flows WHERE id = ?');
  const insert = db.prepare(`INSERT INTO flows (${FLOW_COLUMNS}) VALUES (${FLOW_COLUMNS.map(() => '?')})
    ON CONFLICT (id) DO UPDATE SET time = excluded.time, duration = excluded.duration, count = excluded.count, bytes = excluded.bytes, up = excluded.up`);
  const learn = db.prepare(`INSERT INTO ip_names VALUES (?, ?, ?, ?)
    ON CONFLICT (ip) DO UPDATE SET domain = excluded.domain, site = excluded.site, seen = excluded.seen WHERE excluded.seen > seen`);
  const contact = db.prepare(`INSERT INTO contacts VALUES (?, ?, ?, ?)
    ON CONFLICT (device, dest) DO UPDATE SET first = min(first, excluded.first), last = max(last, excluded.last)`);
  transaction(db, () => {
    for (const r of rows) {
      if (!exists.get(r.id)) fresh.push(r);
      insert.run(...FLOW_COLUMNS.map((c) => r[c]));
      if (r.kind !== 'external') continue;
      if (r.domain && !resolverName(r.remote_ip)) learn.run(r.remote_ip, r.domain, r.site, r.time);
      if (r.direction !== 'incoming') contact.run(r.device, r.site ?? r.remote_ip, r.time, r.time);
    }
  });
  return fresh;
}

export const getMeta = (db: Db, key: string) => (db.prepare('SELECT value FROM meta WHERE key = ?').get(key) as any)?.value as string | undefined;
export const setMeta = (db: Db, key: string, value: string | number) => void db.prepare('INSERT OR REPLACE INTO meta VALUES (?, ?)').run(key, String(value));
export const addAlert = (db: Db, a: { id: string; time: number; kind: string; severity: string; title: string; detail: string; device?: string }) =>
  void db.prepare('INSERT OR IGNORE INTO alerts (id, time, kind, severity, title, detail, device) VALUES (?, ?, ?, ?, ?, ?, ?)').run(a.id, a.time, a.kind, a.severity, a.title, a.detail, a.device ?? null);
