import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api } from './api.ts';
import { expect, unexpect, validKey } from './behaviour.ts';
import { openDb, saveFlows } from './db.ts';
import type { Flow } from './flow.ts';
import { findPeers } from './peers.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR, NOW = Date.UTC(2026, 5, 15, 12);
let n = 0;
const flow = (time: number, o: Partial<Flow> = {}): Flow => ({
  id: `p${n++}`, time, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'UDP', port: 40_000 + n, service: null,
  device: 'aa:bb', device_name: 'TV', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 300_000, up: 200_000, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
// Each on its own network, two to a country.
const many = (count: number, o: (i: number) => Partial<Flow> = () => ({}), at = NOW) => Array.from({ length: count }, (_, i) => flow(at - (count - i) * 60_000, { remote_ip: `203.${i}.113.9`, country: ['NL', 'US', 'TH', 'GB', 'CA', 'PY'][i >> 1]!, ...o(i) }));
const setup = (rows: Flow[]) => { const db = openDb(':memory:'); saveFlows(db, rows); return db; };
const find = (db: any, days = 1, device?: string) => findPeers(db, NOW - days * DAY, NOW, device);
const count = (rows: Flow[]) => find(setup(rows), 7).length;

test('a device swapping data with many strangers is listed once, with its totals', () => {
  const db = setup([...many(12), ...many(10, undefined, NOW - 3 * DAY)]);
  const short = (p: any) => [p.name, p.addresses, p.countries, p.days, p.busiest, p.sent, p.expected];
  assert.deepEqual(find(db).map(short), [['TV', 12, 6, 1, 12, 2_400_000, false]]);
  assert.deepEqual(find(db, 7).map(short), [['TV', 12, 6, 2, 12, 4_400_000, false]]);
  assert.equal(find(db, 1 / 24).length, 1, 'always looks at a whole day');
  assert.equal(find(db, 7, 'other').length, 0);
  assert.equal(find(setup(many(10, () => ({ up: null }))))[0]!.sent, null, 'not recorded is not the same as nothing');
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


test('can be marked as expected, and the log can show exactly these connections', () => {
  const db = setup([...many(12), flow(NOW - HOUR, { port: 443 }), flow(NOW - HOUR, { protocol: 'TCP' })]);
  assert.ok(validKey('peers'));
  expect(db, 'aa:bb', 'peers', 1); assert.equal(find(db)[0]!.expected, true);
  unexpect(db, 'aa:bb', 'peers'); assert.equal(find(db)[0]!.expected, false);
  assert.equal((api(db, '/api/security', new URLSearchParams({ range: '24h' }), NOW) as any).peers.length, 1);
  assert.equal((api(db, '/api/flows', new URLSearchParams({ peers: '1' }), NOW) as any).rows.length, 12);
});
