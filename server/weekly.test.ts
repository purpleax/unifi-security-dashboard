process.env.TZ = 'UTC';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api, BadRequest } from './api.ts';
import { openDb, saveFlows } from './db.ts';
import type { Flow } from './flow.ts';
import { weekly, weekStart } from './weekly.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR;
// Wednesday 17 June 2026 at noon. Last week ran from Monday 8 June.
const NOW = Date.UTC(2026, 5, 17, 12), THIS = Date.UTC(2026, 5, 15), LAST = THIS - 7 * DAY, BEFORE = LAST - 7 * DAY;
let n = 0;
const flow = (time: number, o: Partial<Flow> = {}): Flow => ({
  id: `w${n++}`, time, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'TCP', port: 443, service: null,
  device: 'aa', device_name: 'Laptop', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 0, up: 0, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
const stopped = (time: number, count: number, o: Partial<Flow> = {}) => flow(time, { action: 'blocked', count, policy: 'Region Blocking', ...o });
const attempt = (time: number, count: number, o: Partial<Flow> = {}) => stopped(time, count, { direction: 'incoming', device: 'gateway', port: 23, ...o });
const old = () => attempt(BEFORE - 40 * DAY, 1);
function setup(rows: Flow[], from?: number, to = NOW) {
  const db = openDb(':memory:');
  saveFlows(db, rows);
  if (from) db.prepare("WITH RECURSIVE m (t) AS (SELECT ? UNION ALL SELECT t + 60000 FROM m WHERE t + 60000 <= ?) INSERT INTO wan (time, status) SELECT t, 'ok' FROM m").run(from, to);
  return db;
}

test('weeks run from Monday to Sunday and open on the last finished one', () => {
  assert.equal(weekStart(NOW), THIS);
  assert.equal(weekStart(THIS - 1), LAST);
  const w = weekly(setup([old()]), null, NOW);
  assert.deepEqual([w.start, w.end, w.last, w.earlier, w.finished, w.next, w.previous], [LAST, THIS, THIS - DAY, BEFORE, true, THIS, BEFORE]);
  assert.equal(weekly(setup([flow(THIS + HOUR)]), null, NOW).start, THIS); // nothing recorded before this week
});

test('compares an unfinished week with the same part of the week before', () => {
  const w = weekly(setup([old(), stopped(NOW - HOUR, 30), stopped(NOW - 7 * DAY - HOUR, 10), stopped(NOW - 7 * DAY + HOUR, 99)]), NOW, NOW);
  assert.deepEqual([w.finished, w.next, w.home], [false, null, { now: 30, before: 10 }]);
});

test('shows what changed and what carried on, per device and rule', () => {
  const w = weekly(setup([old(),
    stopped(LAST + DAY, 10, { country: 'RU' }), stopped(BEFORE + DAY, 200, { country: 'RU' }), stopped(BEFORE + DAY, 90, { country: 'BY' }),
    stopped(LAST + DAY, 50, { device: 'bb', device_name: 'TV', country: 'MM' }), stopped(BEFORE + DAY, 52, { device: 'bb', device_name: 'TV', country: 'MM' }),
    stopped(LAST + DAY, 5, { device: 'cc', device_name: 'Phone' })]), LAST, NOW);
  assert.deepEqual(w.changes.map((c) => [c.name, c.before, c.now, c.countries]), [['Laptop', 290, 10, ['RU', 'BY']]]);
  assert.deepEqual(w.going.same.map((c) => [c.name, c.before, c.now]), [['TV', 52, 50]]);
  assert.deepEqual(w.facts.map((f) => f.type), ['home']);
});

test('likely file sharing is not counted as attempts to get in', () => {
  const w = weekly(setup([old(), attempt(LAST + DAY, 7), attempt(LAST + DAY, 40, { protocol: 'UDP', port: 51413 })]), LAST, NOW);
  assert.deepEqual(w.outside, { now: 7, before: 0, sharing: 40 });
});

test('blocked traffic is not compared with a week before the history starts', () => {
  const w = weekly(setup([stopped(LAST + HOUR, 500)]), LAST, NOW);
  assert.deepEqual([w.comparable, w.changes, w.facts], [false, [], []]);
});

test('data use is only compared when both weeks were recorded in full', () => {
  const rows = () => [old(), flow(LAST + DAY, { bytes: 9e9, up: 1e9 }), flow(BEFORE + DAY, { bytes: 1e9, up: 1e6 })];
  const full = weekly(setup(rows(), BEFORE), LAST, NOW), half = weekly(setup(rows(), LAST), LAST, NOW), part = weekly(setup(rows(), LAST + 3 * DAY), LAST, NOW);
  assert.deepEqual([full.recorded, full.data], [{ now: true, before: true }, { now: 9e9, before: 1e9 }]);
  assert.deepEqual(full.changes.map((c) => c.type).sort(), ['data', 'up']);
  assert.deepEqual([half.recorded, half.changes], [{ now: true, before: false }, []]);
  assert.deepEqual(part.recorded, { now: false, before: false });
});

test('uploads are left out when older records have no figure for them', () => {
  const w = weekly(setup([old(), flow(LAST + DAY, { bytes: 9e9, up: null })], BEFORE), LAST, NOW);
  assert.deepEqual([w.recorded.now, w.uploads.now], [true, false]);
});

test('places are new only after a week of recording, and if missing from the 30 days before', () => {
  const rows = () => [old(), flow(BEFORE + DAY, { country: 'NL' }), flow(LAST + DAY, { country: 'NL' }), flow(LAST + 2 * DAY, { country: 'JP', remote_ip: '198.51.100.7', site: 'example.jp' }),
    flow(LAST + 2 * DAY, { direction: 'incoming', port: 32400, device: 'gateway' }), flow(LAST + 3 * DAY, { country: 'PE', remote_ip: '198.51.100.8', protocol: 'UDP', port: 51413 }), flow(LAST + DAY, { country: 'FI', remote_ip: '198.51.100.9', protocol: 'ICMP', port: null })];
  const w = weekly(setup(rows(), BEFORE), LAST, NOW);
  assert.deepEqual([w.fresh.known, w.fresh.from, w.fresh.countries.map((c) => [c.key, c.site]), w.fresh.ways.map((x) => x.port)], [true, null, [['JP', 'example.jp'], ['FI', null]], [32400]]);
  const soon = weekly(setup(rows(), LAST), LAST, NOW);
  assert.deepEqual([soon.fresh.known, soon.fresh.countries], [false, []]);
  // Part of the way through a week, only what came after counts.
  const mid = weekly(setup(rows(), BEFORE + 3 * DAY), LAST, NOW);
  assert.deepEqual([mid.fresh.from, mid.fresh.countries], [LAST + 3 * DAY, []]);
});

test('reports threats, new devices and addresses that keep returning', () => {
  const db = setup([old(), ...['aa', 'bb'].map((device) => attempt(LAST + DAY, 1, { device, remote_ip: '192.0.2.5', threat: 'Listed address', risk: 'medium' })),
    flow(LAST + DAY, { remote_ip: '192.0.2.6', risk: 'high' }), stopped(LAST + DAY, 3, { kind: 'local', remote_ip: '192.168.0.2', risk: 'medium' }), ...Array.from({ length: 12 }, (_, i) => attempt(THIS - (i + 1) * DAY + HOUR, 2, { remote_ip: '192.0.2.7' }))]);
  db.prepare("INSERT INTO devices (mac, name, first_seen) VALUES ('dd', 'Plug', ?), ('ee', 'Older', ?)").run(LAST + HOUR, BEFORE);
  const w = weekly(db, LAST, NOW);
  assert.deepEqual(w.facts.map((f: any) => [f.type, f.ip ?? f.n, f.devices]), [['through', '192.0.2.6', 1], ['stopped', '192.0.2.5', 2], ['devices', 1, undefined]]);
  assert.deepEqual(w.fresh.devices.map((d) => d.name), ['Plug']);
  assert.deepEqual(w.going.returning.map((r) => [r.ip, r.days, r.attempts]), [['192.0.2.7', 12, 24]]);
});

test('refuses a week that makes no sense', () => {
  const db = setup([old()]), ask = (week: string) => api(db, '/api/weekly', new URLSearchParams({ week }), NOW) as any;
  for (const bad of ['x', '-5', String(NOW + DAY)]) assert.throws(() => ask(bad), BadRequest);
  assert.equal(ask(String(LAST + 2 * DAY)).start, LAST);
  assert.equal(ask('1').start, weekStart(BEFORE - 40 * DAY)); // as far back as the history goes
});
