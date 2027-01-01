import { existsSync, readFileSync, statSync } from 'node:fs';
import { BlockList, isIP, isIPv4 } from 'node:net';
import { join } from 'node:path';
import { ownerOf } from './owners.ts';
import { download, replaceFile } from './download.ts';
import { transaction, type Db } from './db.ts';
import type { Flow } from './flow.ts';

// Public lists of known malicious addresses and names, downloaded once a day and searched here.
const DAY = 86_400_000, STALE = 14 * DAY, WINDOW = 30 * DAY, QUIET = 7 * DAY;
type Match = (ip: string, name: string | null) => boolean;
interface Loaded { entries: number; dated?: number; match: Match }
export interface List { name: string; file: string; urls: string[]; least: number; alert: boolean; load: (text: string) => Loaded }

function networks(text: string): Loaded {
  const block = new BlockList();
  let entries = 0, dated: number | undefined;
  for (const line of text.split('\n')) {
    if (!line.startsWith('{')) continue;
    const row = JSON.parse(line);
    if (row.timestamp) dated = Math.max(dated ?? 0, Number(row.timestamp) * 1000);
    const [ip, bits] = String(row.cidr ?? '').split('/');
    if (!isIP(ip!) || !(Number(bits) >= 8)) continue; // a mistake that wide would match half the internet
    block.addSubnet(ip!, Number(bits), isIPv4(ip!) ? 'ipv4' : 'ipv6');
    entries++;
  }
  return { entries, dated, match: (ip) => block.check(ip, isIPv4(ip) ? 'ipv4' : 'ipv6') };
}

function addresses(text: string): Loaded {
  const set = new Set(text.split('\n').map((l) => l.trim()).filter((l) => isIP(l)));
  return { entries: set.size, match: (ip) => set.has(ip) };
}

function domains(text: string): Loaded {
  const set = new Set(text.split('\n').map((l) => l.trim().toLowerCase()).filter((l) => l && l[0] !== '#' && l.includes('.')));
  const dated = Date.parse(/^# Last modified: (.+)$/m.exec(text)?.[1] ?? '');
  return { entries: set.size, ...(dated && { dated }), match: (_, name) => {
    // A listed name covers everything under it.
    for (let part = name?.toLowerCase().replace(/\.$/, '') ?? ''; part.includes('.'); part = part.slice(part.indexOf('.') + 1)) if (set.has(part)) return true;
    return false;
  } };
}

// In order of how much a match means. The last only ever labels an address.
export const LISTS: List[] = [
  { name: 'Spamhaus DROP', file: 'threat-drop.json', urls: ['https://www.spamhaus.org/drop/drop_v4.json', 'https://www.spamhaus.org/drop/drop_v6.json'], least: 500, alert: true, load: networks },
  { name: 'HaGeZi', file: 'threat-names.txt', urls: ['https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/wildcard/tif.medium-onlydomains.txt'], least: 50_000, alert: true, load: domains },
  { name: 'IPsum', file: 'threat-ipsum.txt', urls: ['https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt'], least: 2_000, alert: false, load: addresses },
];
const loaded = new Map<string, Loaded>();
const known = new Map<string, string | null>();

export function listedOn(ip: string, name: string | null): string | null {
  if (!isIP(ip)) return null;
  const key = `${ip} ${name ?? ''}`;
  let found = known.get(key);
  if (found !== undefined) return found;
  found = LISTS.find((l) => loaded.get(l.name)?.match(ip, name))?.name ?? null;
  if (known.size > 200_000) known.clear();
  known.set(key, found);
  return found;
}

export function loadList(list: List, text: string) {
  const next = list.load(text);
  if (next.entries < list.least) throw new Error('the list is incomplete');
  loaded.set(list.name, next);
  known.clear();
}
export function loadSavedLists(dir: string) {
  for (const list of LISTS) if (existsSync(join(dir, list.file))) loadList(list, readFileSync(join(dir, list.file), 'utf8'));
}
export const forgetLists = () => { loaded.clear(); known.clear(); };

// Loads the saved copy, and fetches a new one each day. A bad download never replaces a good
// list. Fails when the author has stopped updating it, but keeps using what there is.
export async function keepList(list: List, dir: string, changed: () => void, now = Date.now(), get: (url: string) => Promise<Uint8Array> = (url) => download(url, 40_000_000)) {
  const file = join(dir, list.file);
  if (!loaded.has(list.name) && existsSync(file)) {
    try { loadList(list, readFileSync(file, 'utf8')); changed(); } catch (e: any) { console.error(`${list.name}: saved list unusable (${e.message})`); }
  }
  if (!loaded.has(list.name) || !existsSync(file) || now - statSync(file).mtimeMs >= DAY) {
    const parts: string[] = [];
    for (const url of list.urls) parts.push(Buffer.from(await get(url)).toString());
    const text = parts.join('\n');
    loadList(list, text);
    replaceFile(file, Buffer.from(text));
    changed();
  }
  const dated = loaded.get(list.name)!.dated;
  if (dated && now - dated > STALE) throw new Error(`its author last updated it on ${new Date(dated).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' })}`);
}

// Only connections your devices made and that got through. Uses the connection's own name:
// one worked out from the address could belong to another site on the same server.
export const REACHED = "f.kind = 'external' AND f.direction <> 'incoming' AND f.action <> 'blocked'";
const alerting = new Set(LISTS.filter((l) => l.alert).map((l) => l.name));

// One alert per device and list, counted from the stored connections.
function group(db: Db, device: string, list: string, now: number) {
  const rows = db.prepare(`SELECT f.time, f.count, f.remote_ip, f.domain, f.device_name FROM flows f
    WHERE f.device = ? AND f.time >= ? AND ${REACHED} AND listed(f.remote_ip, f.domain) = ? ORDER BY f.time`).all(device, now - WINDOW, list) as any[];
  const last = rows.at(-1);
  if (!last) return;
  const id = `listed:${device}:${list}`, total = rows.reduce((n, r) => n + r.count, 0), owner = ownerOf(last.remote_ip);
  const old = db.prepare('SELECT dismissed, signals FROM alerts WHERE id = ?').get(id) as any;
  const before = new Set<string>(JSON.parse(old?.signals ?? '[]')), places = new Set(rows.map((r) => String(r.domain ?? r.remote_ip)));
  // Once dismissed it stays quiet, unless there is somewhere new or it is still going a week later.
  const quiet = old?.dismissed && last.time <= old.dismissed + QUIET && [...places].every((p) => before.has(p)) ? old.dismissed : 0;
  const since = new Date(rows[0].time).toLocaleDateString('en-GB', { day: 'numeric', month: 'short' });
  const detail = `${total.toLocaleString('en')} ${total === 1 ? 'connection' : 'connections'} since ${since}, not blocked. Latest: ${last.device_name} to ${last.domain ?? last.remote_ip}${owner ? ` (${owner})` : ''}`;
  db.prepare(`INSERT OR REPLACE INTO alerts (id, time, kind, severity, title, detail, dismissed, device, signals) VALUES (?, ?, 'listed', 'critical', ?, ?, ?, ?, ?)`)
    .run(id, last.time, `Reached ${list === 'HaGeZi' ? 'a name' : 'an address'} on a threat list: ${list}`, detail, quiet, device, JSON.stringify([...new Set([...before, ...places])]));
}

export function listedAlerts(db: Db, rows: Flow[], now = Date.now()) {
  const hits = new Map<string, [string, string]>();
  for (const r of rows) {
    if (r.kind !== 'external' || r.direction === 'incoming' || r.action === 'blocked') continue;
    const list = listedOn(r.remote_ip, r.domain);
    if (list && alerting.has(list)) hits.set(`${r.device} ${list}`, [r.device, list]);
  }
  if (hits.size) transaction(db, () => { for (const [device, list] of hits.values()) group(db, device, list, now); });
}

// Addresses are often listed days after they start causing trouble, so each new list is checked against the last 30 days.
export function recheckListed(db: Db, now = Date.now()) {
  const hits = db.prepare(`SELECT DISTINCT f.device, listed(f.remote_ip, f.domain) list FROM flows f WHERE f.time >= ? AND ${REACHED} AND list IS NOT NULL`).all(now - WINDOW) as any[];
  transaction(db, () => { for (const h of hits) if (alerting.has(h.list)) group(db, h.device, h.list, now); });
}

// Everything on a list, in either direction, whether or not it was blocked.
export const listedSeen = (db: Db, since: number, device: string | null) => db.prepare(`SELECT f.remote_ip ip, ip_owner(f.remote_ip) owner, coalesce(f.domain, n.domain) domain,
    f.domain IS NULL AND n.domain IS NOT NULL inferred, listed(f.remote_ip, coalesce(f.domain, n.domain)) listed, max(f.country) country, f.direction = 'incoming' incoming, f.action = 'blocked' blocked,
    group_concat(DISTINCT coalesce(d.name, f.device_name)) devices, sum(f.count) flows, max(f.time) last
  FROM flows f LEFT JOIN ip_names n ON n.ip = f.remote_ip LEFT JOIN devices d ON d.mac = f.device
  WHERE f.time >= ?${device ? ' AND f.device = ?' : ''} AND f.kind = 'external' AND listed(f.remote_ip, coalesce(f.domain, n.domain)) IS NOT NULL
  GROUP BY f.remote_ip, incoming, blocked ORDER BY blocked, incoming, listed = 'IPsum', flows DESC LIMIT 200`).all(...(device ? [since, device] : [since]));
