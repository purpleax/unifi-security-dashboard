import countryData from './countries.json' with { type: 'json' };
import { call, CertificateChanged, dataDir } from './gateway.ts';
import { trackAway } from './away.ts';
import { checkBehaviour, forgetDays } from './behaviour.ts';
import { addAlert, getMeta, saveFlows, setMeta, transaction, type Db } from './db.ts';
import { checkCheckins } from './checkins.ts';
import { checkDns, chosenDns } from './dns.ts';
import { keepOwners } from './owners.ts';
import { checkPeers } from './peers.ts';
import { checkScans } from './scans.ts';
import { refreshBlocked, threatAlerts } from './threats.ts';
import { keepList, listedAlerts, LISTS, recheckListed } from './threatlists.ts';
import { waysIn } from './inbound.ts';
import { fillTemplate, toRow, type Flow } from './flow.ts';

const countries = countryData as unknown as Record<string, [string, number, number, number]>;
const NET = '/proxy/network';
const V2 = `${NET}/v2/api/site/default`;
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const RETENTION = Math.max(1, Number(process.env.RETENTION_DAYS) || 365) * DAY;

// One entry per data source, so the dashboard can say which one stopped working.
export const sources: Record<string, { ok: boolean; at: number; error?: string }> = {};
export let backfilling = false;

// Newly reported connections with an outside address, for the live map.
export interface Live extends Flow { seq: number }
let seq = 0;
const recent: Live[] = [];
export function publish(rows: Flow[]) {
  for (const r of rows.toSorted((a, b) => a.time - b.time)) if (r.kind === 'external') recent.push({ ...r, seq: ++seq });
  recent.splice(0, recent.length - 1000);
}
export const liveSince = (after: number) => ({ seq, rows: after > seq ? recent.slice() : recent.filter((r) => r.seq > after) });

async function fetchOk(method: 'GET' | 'POST', path: string, body?: unknown) {
  const { status, json } = await call(method, path, body);
  if (status !== 200 || json === undefined) throw new Error(`HTTP ${status}`);
  return json;
}
async function track(name: string, work: () => Promise<void>) {
  try {
    await work();
    sources[name] = { ok: true, at: Date.now() };
  } catch (e: any) {
    const error = e.code ?? e.message ?? 'failed';
    if (sources[name]?.ok !== false || sources[name].error !== error) console.error(`${name}: ${error}`);
    sources[name] = { ok: false, at: Date.now(), error };
    if (e instanceof CertificateChanged) {
      return { certificate: e.message };
    }
  }
}

async function pages(path: string, from: number, to: number, onRows: (rows: any[]) => void, extra = {}) {
  for (let pageNumber = 0; pageNumber < 200; pageNumber++) {
    const r = await fetchOk('POST', path, { timestampFrom: from, timestampTo: to, pageNumber, pageSize: 500, ...extra });
    if (!Array.isArray(r.data)) throw new Error('unexpected answer');
    onRows(r.data);
    const more = r.has_next ?? pageNumber + 1 < (r.total_page_count ?? 0);
    if (!more || !r.data.length) return;
  }
}

// The gateway cuts any answer off at 5,000 connections, newest first, and over longer
// periods leaves out most blocked ones unless they are asked for by themselves.
export const ANSWER_LIMIT = 5000, SHORT = 16 * MIN;
type Read = (from: number, to: number, onRows: (rows: any[]) => void, extra: object) => Promise<void>;
export async function readFlows(read: Read, from: number, to: number, onRows: (rows: any[]) => void) {
  if (to - from <= SHORT) return read(from, to, onRows, {});
  for (const action of ['blocked', 'allowed']) {
    for (let end = to; ;) {
      let count = 0, oldest = end;
      await read(from, end, (rows) => {
        count += rows.length;
        for (const r of rows) if (r.time < oldest) oldest = r.time;
        onRows(rows);
      }, { action: [action] });
      if (count < ANSWER_LIMIT || oldest >= end) break;
      end = oldest;
    }
  }
}

async function collectFlows(db: Db, from: number, to: number) {
  await readFlows((a, b, onRows, extra) => pages(`${V2}/traffic-flows`, a, b, onRows, extra), from, to, (raw) => {
    const rows = raw.map(toRow).filter((r): r is Flow => r !== null);
    const fresh = saveFlows(db, rows);
    if (!backfilling) publish(fresh);
    threatAlerts(db, rows);
    listedAlerts(db, rows);
  });
}

async function collectSecurityLog(db: Db, from: number, to: number) {
  await pages(`${V2}/system-log/all`, from, to, (rows) => {
    for (const e of rows) {
      if (e.category !== 'SECURITY' || e.type === 'THREAT_DETECTION_AND_PREVENTION') continue; // threats come from flows
      addAlert(db, {
        id: `log:${e.id}`, time: e.timestamp, kind: 'security', severity: e.severity === 'HIGH' ? 'critical' : 'warning',
        title: fillTemplate(e.title_raw ?? 'Security event', e.parameters), detail: fillTemplate(e.message_raw ?? '', e.parameters),
      });
    }
  });
}

export async function collectDevices(db: Db) {
  const [active, past] = await Promise.all([
    fetchOk('GET', `${V2}/clients/active`), fetchOk('GET', `${V2}/clients/history?withinHours=720`),
  ]);
  if (!Array.isArray(active) || !Array.isArray(past)) throw new Error('unexpected answer');
  // Just after the gateway restarts it knows of no devices. That doesn't mean they all left.
  if (!active.length) throw new Error('no devices listed');
  saveDevices(db, active, past, Date.now());
}

export function saveDevices(db: Db, active: any[], past: any[], now: number) {
  const known = new Set((db.prepare('SELECT mac FROM devices').all() as any[]).map((d) => d.mac));
  const first = getMeta(db, 'devices_loaded') === undefined;
  const save = db.prepare(`INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (mac) DO UPDATE SET
    name = excluded.name, ip = coalesce(excluded.ip, ip), network = coalesce(excluded.network, network), vendor = excluded.vendor,
    last_seen = max(excluded.last_seen, coalesce(last_seen, 0)), online = excluded.online`);
  transaction(db, () => {
    db.exec('UPDATE devices SET online = 0');
    for (const [list, online] of [[past, 0], [active, 1]] as const) {
      for (const c of list) {
        if (c.unifi_device || !c.mac) continue;
        const name = c.display_name || c.name || c.hostname || c.mac;
        save.run(c.mac, name, c.ip ?? c.last_ip ?? null, c.network_name ?? c.last_connection_network_name ?? null, c.oui || null,
          (c.first_seen ?? now / 1000) * 1000, online ? now : (c.last_seen ?? 0) * 1000, online);
        if (!first && !known.has(c.mac)) {
          known.add(c.mac);
          addAlert(db, {
            id: `device:${c.mac}`, time: now, kind: 'device', severity: 'warning', title: `New device: ${name}`,
            detail: [c.ip ?? c.last_ip, c.oui, c.network_name].filter(Boolean).join(' · '),
          });
        }
      }
    }
    setMeta(db, 'devices_loaded', now);
  });
  trackAway(db, now);
}

export function saveWan(db: Db, now: number, status: string, latency: number | null, availability: number | null, isp: string | null) {
  const before = db.prepare("SELECT status FROM wan WHERE status <> 'unreachable' ORDER BY time DESC LIMIT 1").get() as any;
  db.prepare('INSERT OR REPLACE INTO wan VALUES (?, ?, ?, ?, ?)').run(now, status, latency, availability, isp);
  if (!before || status === 'unreachable' || before.status === status) return;
  const up = status === 'ok';
  addAlert(db, {
    id: `wan:${now}`, time: now, kind: 'internet', severity: up ? 'good' : 'critical',
    title: up ? 'Internet is back' : 'Internet problem', detail: up ? 'The gateway reports a working connection' : `The gateway reports: ${status}`,
  });
}

async function collectWan(db: Db) {
  try {
    const health = await fetchOk('GET', `${NET}/api/s/default/stat/health`);
    const part = (name: string) => health.data?.find((x: any) => x.subsystem === name);
    const wan = part('wan'), www = part('www'), stats = wan?.uptime_stats?.WAN;
    saveWan(db, Date.now(), www?.status ?? wan?.status ?? 'unknown', stats?.latency_average ?? www?.latency ?? null, stats?.availability ?? null, wan?.isp_name ?? null);
  } catch (e) {
    saveWan(db, Date.now(), 'unreachable', null, null, null);
    throw e;
  }
}

// Where to draw home on the map: HOME_LOCATION, or the country set on the gateway.
async function collectHome(db: Db) {
  const [lat, lng] = (process.env.HOME_LOCATION ?? '').split(',').map(Number);
  if (process.env.HOME_LOCATION && Math.abs(lat!) <= 90 && Math.abs(lng!) <= 180) return setMeta(db, 'home', JSON.stringify([lat, lng]));
  const r = await fetchOk('GET', `${NET}/api/s/default/get/setting/country`);
  const code = Number(r.data?.[0]?.code);
  const country = Object.values(countries).find((c) => c[3] === code);
  if (country) setMeta(db, 'home', JSON.stringify([country[1], country[2]]));
}

async function collectApps(db: Db) {
  const save = db.prepare('INSERT OR REPLACE INTO apps VALUES (?, ?)');
  for (let offset = 0; offset < 20_000;) {
    const r = await fetchOk('GET', `${NET}/integration/v1/dpi/applications?limit=200&offset=${offset}`);
    if (!r.data?.length) return;
    transaction(db, () => r.data.forEach((a: any) => save.run(a.id, a.name)));
    offset += r.data.length;
    if (offset >= r.totalCount) return;
  }
}

// Everything that can let the internet in: UPnP, port forwards and firewall rules.
async function collectWaysIn(db: Db) {
  const [settings, forwards, policies, zones] = await Promise.all([
    fetchOk('GET', `${NET}/api/s/default/get/setting/usg`), fetchOk('GET', `${NET}/api/s/default/rest/portforward`),
    fetchOk('GET', `${V2}/firewall-policies`), fetchOk('GET', `${V2}/firewall/zone`),
  ]);
  setMeta(db, 'ways_in', JSON.stringify(waysIn(settings, forwards, policies, zones, Date.now())));
}

async function collectChosenDns(db: Db) {
  const [networks, doh] = await Promise.all([fetchOk('GET', `${NET}/api/s/default/rest/networkconf`), fetchOk('GET', `${NET}/api/s/default/get/setting/doh`)]);
  setMeta(db, 'dns_chosen', JSON.stringify(chosenDns(networks, doh, Date.now())));
}

function prune(db: Db) {
  const cutoff = Date.now() - RETENTION;
  for (const table of ['flows', 'wan', 'alerts']) db.prepare(`DELETE FROM ${table} WHERE time < ?`).run(cutoff);
  db.prepare('DELETE FROM contacts WHERE last < ?').run(cutoff);
  db.prepare('DELETE FROM absences WHERE returned < ?').run(cutoff);
  db.prepare('DELETE FROM ip_names WHERE seen < ?').run(cutoff);
}

export function startCollector(db: Db) {
  let certificateError: string | undefined;
  const every = (ms: number, work: () => Promise<unknown>) => {
    const loop = async () => {
      if (!certificateError) await work();
      setTimeout(loop, ms);
    };
    void loop();
  };
  const run = async (name: string, work: () => Promise<void>) => {
    certificateError = (await track(name, work))?.certificate ?? certificateError;
  };

  every(MIN, () => run('internet', () => collectWan(db)));
  every(MIN, () => run('devices', () => collectDevices(db)));
  every(DAY, () => run('home country', () => collectHome(db)));
  every(DAY, () => run('app names', () => collectApps(db)));
  every(HOUR, () => run('DNS settings', () => collectChosenDns(db)));
  if (process.env.NETWORK_OWNERS !== 'off') every(HOUR, () => run('network owners', async () => { if (await keepOwners(dataDir)) refreshBlocked(db); }));
  if (process.env.THREAT_LISTS !== 'off') every(HOUR, async () => {
    for (const list of LISTS) await run(`threat list ${list.name}`, () => keepList(list, dataDir, () => recheckListed(db)));
  });
  every(HOUR, () => run('ways in', () => collectWaysIn(db)));
  every(5 * MIN, () => run('security log', async () => {
    const now = Date.now();
    await collectSecurityLog(db, Number(getMeta(db, 'log_until') ?? now - 30 * DAY) - 15 * MIN, now);
    setMeta(db, 'log_until', now);
  }));
  // The gateway publishes a connection a few seconds after it ends, so re-read the last
  // two minutes each time, and the last fifteen once a minute to catch stragglers.
  let fullPass = 0;
  every(5_000, () => run('flows', async () => {
    const now = Date.now();
    const until = Number(getMeta(db, 'flows_until') ?? 0);
    const full = now - fullPass > MIN;
    // Read everything again once, because earlier versions missed most of the blocked history.
    const repaired = getMeta(db, 'history_complete') === '1';
    const from = Math.max(repaired ? until - (full ? 15 : 2) * MIN : 0, now - 30 * DAY);
    backfilling = now - from > HOUR;
    try {
      // Newest day first, so the dashboard is useful straight away.
      for (let to = now; to > from; to -= DAY) await collectFlows(db, Math.max(from, to - DAY), to);
      setMeta(db, 'flows_until', now);
      if (!repaired) setMeta(db, 'history_complete', 1);
      if (full) fullPass = now;
    } finally {
      if (backfilling) forgetDays(db);
      backfilling = false;
    }
  }));
  every(5 * MIN, async () => {
    if (backfilling || !getMeta(db, 'flows_until')) return;
    for (const [name, check] of [['behaviour', checkBehaviour], ['DNS', checkDns], ['check-in', checkCheckins], ['scan', checkScans], ['peer-to-peer', checkPeers]] as const) {
      try { check(db); } catch (e) { console.error(`${name} check:`, e); }
    }
  });
  every(DAY, async () => prune(db));
}
