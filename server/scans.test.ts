import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api, BadRequest } from './api.ts';
import { expect, validKey } from './behaviour.ts';
import { openDb, saveFlows, setMeta } from './db.ts';
import type { Flow } from './flow.ts';
import { checkScans } from './scans.ts';
import { dismiss } from './threats.ts';

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR, NOW = Date.UTC(2026, 5, 15, 12);
let n = 0;
const flow = (time: number, o: Partial<Flow> = {}): Flow => ({
  id: `s${n++}`, time, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'TCP', port: 23, service: null,
  device: 'aa:bb', device_name: 'Camera', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 100, up: 40, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
const many = (count: number, each: (i: number) => Partial<Flow>, gap = 10_000, end = NOW - MIN) => Array.from({ length: count }, (_, i) => flow(end - (count - 1 - i) * gap, each(i)));
const setup = (rows: Flow[]) => { const db = openDb(':memory:'); setMeta(db, 'flows_until', NOW); saveFlows(db, rows); return db; };
const alerts = (db: any) => db.prepare('SELECT * FROM alerts ORDER BY id').all() as any[];
const titles = (rows: Flow[]) => { const db = setup(rows); checkScans(db, NOW); return alerts(db).map((a) => `${a.severity}: ${a.detail}`); };
const ip = (i: number) => `203.0.113.${i + 1}`, home = (i: number) => `10.9.0.${i + 1}`;

test('each kind of scan raises one alert that says what was tried', () => {
  assert.deepEqual(titles(many(13, (i) => ({ remote_ip: ip(i) }))), ['critical: Camera tried 13 addresses on port 23 (Telnet) in 2 minutes']);
  assert.deepEqual(titles(many(5, (i) => ({ remote_ip: home(i), kind: 'local', port: 8080, action: 'blocked' }))), ['warning: Camera tried 5 addresses on port 8080 in a minute, all blocked']);
  assert.deepEqual(titles(many(10, (i) => ({ remote_ip: '10.9.0.4', kind: 'local', port: 100 + i }))), ['warning: Camera tried 10 ports on 10.9.0.4 in 2 minutes']);
  assert.deepEqual(titles(many(10, (i) => ({ remote_ip: '10.0.0.1', kind: 'gateway', direction: 'local', port: 100 + i }))), ['warning: Camera tried 10 ports on the gateway, 10.0.0.1, in 2 minutes']);
});

test('ordinary use is left alone', () => {
  assert.deepEqual(titles(many(40, (i) => ({ remote_ip: ip(i), port: 443 }))), [], 'many websites');
  assert.deepEqual(titles(many(40, (i) => ({ remote_ip: ip(i), port: 40_000 + i, protocol: 'UDP' }))), [], 'calls and file sharing');
  assert.deepEqual(titles(many(40, () => ({}))), [], 'one address, many times');
  assert.deepEqual(titles(many(4, (i) => ({ remote_ip: ip(i) }))), [], 'too few');
  assert.deepEqual(titles(many(8, (i) => ({ remote_ip: ip(i) }), 20 * MIN)), [], 'too slow');
  assert.deepEqual(titles(many(40, (i) => ({ remote_ip: ip(i), direction: 'incoming' }))), [], 'from outside');
});

test('a scan that carries on updates its alert, and a dismissed one stays away for a day', () => {
  const db = setup(many(6, (i) => ({ remote_ip: ip(i) })));
  checkScans(db, NOW); checkScans(db, NOW + MIN);
  assert.equal(alerts(db).length, 1);
  const go = (count: number, at: number) => { saveFlows(db, many(count, (i) => ({ remote_ip: ip(i) }), 10_000, at)); setMeta(db, 'flows_until', at); checkScans(db, at + MIN); return alerts(db)[0]; };
  assert.match(go(20, NOW + 10 * MIN).detail, /20 addresses/);
  dismiss(db, alerts(db)[0].id);
  assert.ok(go(20, NOW + HOUR).dismissed);
  assert.equal(go(20, NOW + 2 * DAY).dismissed, 0);
  assert.equal(alerts(db).length, 1);
});

test('finds a scan from before an outage once its records arrive', () => {
  const db = setup([]);
  checkScans(db, NOW); checkScans(db, NOW + 10 * HOUR);
  saveFlows(db, many(6, (i) => ({ remote_ip: ip(i) }), 10_000, NOW + HOUR));
  checkScans(db, NOW + 10 * HOUR);
  assert.equal(alerts(db).length, 1);
});

test('expected scans are quiet, and the log can show exactly what was tried', () => {
  const db = setup([...many(6, (i) => ({ remote_ip: ip(i) })), flow(NOW - MIN, { port: 8023 }), flow(NOW - MIN, { remote_ip: '203.0.113.23', port: 443 })]);
  assert.ok(validKey('scan:port:23') && validKey('scan:host:2001:db8::1') && !validKey('scan:port:x') && !validKey('scan:host:<b>'));
  const log = (scan: string) => (api(db, '/api/flows', new URLSearchParams({ scan }), NOW) as any).rows.length;
  assert.deepEqual([log('port:23'), log('host:203.0.113.23')], [6, 1]);
  assert.throws(() => log('port:1 OR 1'), BadRequest);
  expect(db, 'aa:bb', 'scan:port:23', 1); checkScans(db, NOW);
  assert.equal(alerts(db).length, 0);
});

test('blocked scans from outside are listed without an alert', () => {
  const db = setup([...many(8, (i) => ({ port: 1000 + i, direction: 'incoming', action: 'blocked', device: 'gateway' })), ...many(4, (i) => ({ port: 1000 + i, remote_ip: ip(50), direction: 'incoming', action: 'blocked', device: 'gateway' }))]);
  checkScans(db, NOW);
  const { scans } = api(db, '/api/security', new URLSearchParams(), NOW) as any;
  assert.deepEqual(scans.map((s: any) => [s.ip, s.tried, s.flows]), [['203.0.113.9', 8, 8]]);
  assert.equal(alerts(db).length, 0);
});
