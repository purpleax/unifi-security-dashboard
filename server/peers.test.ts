import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api } from './api.ts';
import { expect, unexpect, validKey } from './behaviour.ts';
import { openDb, saveFlows } from './db.ts';
import type { Flow } from './flow.ts';
import { checkPeers } from './peers.ts';
import { dismiss } from './threats.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR, NOW = Date.UTC(2026, 5, 15, 12);
let n = 0;
const flow = (time: number, o: Partial<Flow> = {}): Flow => ({
  id: `p${n++}`, time, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'UDP', port: 40_000 + n, service: null,
  device: 'aa:bb', device_name: 'TV', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 300_000, up: 200_000, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
// Each on its own network, two to a country.
const many = (count: number, o: (i: number) => Partial<Flow> = () => ({}), at = NOW) => Array.from({ length: count }, (_, i) => flow(at - (count - i) * 60_000, { remote_ip: `203.${i}.113.9`, country: ['NL', 'US', 'TH', 'GB', 'CA', 'PY'][i >> 1]!, ...o(i) }));
const setup = (rows: Flow[]) => { const db = openDb(':memory:'); saveFlows(db, rows); checkPeers(db, NOW); return db; };
const alerts = (db: any) => db.prepare('SELECT * FROM alerts').all() as any[];
const count = (rows: Flow[]) => alerts(setup(rows)).length;

test('a device swapping data with many strangers gets one alert', () => {
  const db = setup(many(12)); checkPeers(db, NOW + HOUR);
  assert.deepEqual(alerts(db).map((a) => [a.severity, a.detail]), [['warning', 'TV connected directly to 12 unnamed addresses in 6 countries within a day, and sent them 2.4 MB. File sharing and some streaming apps do this, and so does some malware']]);
  assert.match(alerts(setup(many(10, () => ({ up: null, country: 'NL' }))))[0].detail, /in one country within a day\. File/, 'nothing said about sending when it is unknown');
});

test('ordinary use is left alone', () => {
  assert.equal(count(many(9)), 0, 'too few');
  assert.equal(count(many(30, (i) => ({ remote_ip: `203.0.113.${i}` }))), 0, 'one network');
  assert.equal(count(many(30, (i) => ({ domain: `a${i}.example`, site: 'a.example' }))), 0, 'known by name');
  assert.equal(count(many(30, () => ({ port: 443 }))), 0, 'web');
  assert.equal(count(many(30, () => ({ port: 3478 }))), 0, 'call setup');
  assert.equal(count(many(30, () => ({ protocol: 'TCP' }))), 0, 'TCP');
  assert.equal(count(many(30, () => ({ action: 'blocked' }))), 0, 'blocked');
  assert.equal(count(many(30, () => ({ direction: 'incoming' }))), 0, 'from outside');
  assert.equal(count(many(12, (i) => i < 6 ? { time: NOW - 30 * HOUR } : {})), 0, 'spread over days');
});

test('a dismissed alert stays away while it carries on, and returns after a quiet week', () => {
  const db = setup(many(12)), go = (at: number) => { saveFlows(db, many(15, undefined, at)); checkPeers(db, at); return alerts(db); };
  dismiss(db, alerts(db)[0].id);
  for (let d = 1; d <= 10; d++) assert.ok(go(NOW + d * DAY)[0].dismissed);
  const back = go(NOW + 18 * DAY);
  assert.deepEqual([back.length, back[0].dismissed], [1, 0]);
});

test('expected devices are quiet, and the log can show exactly these connections', () => {
  const db = openDb(':memory:');
  saveFlows(db, [...many(12), flow(NOW - HOUR, { port: 443 }), flow(NOW - HOUR, { protocol: 'TCP' })]);
  assert.ok(validKey('peers'));
  expect(db, 'aa:bb', 'peers', 1); checkPeers(db, NOW);
  assert.equal(alerts(db).length, 0);
  unexpect(db, 'aa:bb', 'peers'); checkPeers(db, NOW);
  assert.equal(alerts(db).length, 1);
  assert.equal((api(db, '/api/flows', new URLSearchParams({ peers: '1' }), NOW) as any).rows.length, 12);
});
