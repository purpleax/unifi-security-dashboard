process.env.TZ = 'UTC';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api, BadRequest } from './api.ts';
import { openDb, saveFlows } from './db.ts';
import type { Flow } from './flow.ts';
import { trends } from './trends.ts';

const HOUR = 3_600_000, DAY = 24 * HOUR, NOW = Date.UTC(2026, 5, 15, 12);
let n = 0;
const flow = (ago: number, o: Partial<Flow> = {}): Flow => ({
  id: `t${n++}`, time: NOW - ago, duration: 0, count: 1, kind: 'external', direction: 'incoming', action: 'blocked', risk: 'low', protocol: 'TCP', port: 23, service: null,
  device: 'gateway', device_name: 'Gateway', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 0, up: null, policy: 'Region Blocking', policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
const setup = (rows: Flow[]) => { const db = openDb(':memory:'); saveFlows(db, rows); return db; };
const week = (db: any, device: string | null = null) => trends(db, NOW - 7 * DAY, NOW, device);
// Something recorded long ago, so there is a full earlier period to compare with.
const old = () => flow(60 * DAY, { port: 9 });
const log = (db: any, q: Record<string, string>) => (api(db, '/api/flows', new URLSearchParams({ range: '7d', ...q }), NOW) as any).rows;

test('compares a period with the one before it', () => {
  const t = week(setup([old(), flow(DAY, { count: 30 }), flow(2 * DAY, { remote_ip: '203.0.113.8', port: 22, count: 5 }), flow(8 * DAY, { count: 10 }), flow(15 * DAY, { count: 99 })]));
  assert.deepEqual([t.comparable, t.total, t.addresses], [true, { now: 35, before: 10 }, { now: 2, before: 1 }]);
  assert.deepEqual(t.ports, [{ key: 'TCP/23', label: 'Telnet (23)', now: 30, before: 10 }, { key: 'TCP/22', label: 'SSH (22)', now: 5, before: 0 }]);
  assert.equal(t.growing?.key, 'TCP/23');
  assert.deepEqual(t.rule, { name: 'Region Blocking', share: 1 });
});

test('a period that was only partly recorded is not compared', () => {
  const t = week(setup([flow(9 * DAY, { count: 2 }), flow(DAY, { count: 300 })]));
  assert.deepEqual([t.comparable, t.total, t.growing], [false, { now: 300, before: 0 }, null]);
  assert.ok(!t.facts.some((f) => f.type === 'port' || f.type === 'country'));
});

test('likely file sharing is counted apart, and ports attackers look for are not', () => {
  const db = setup([old(), flow(DAY, { protocol: 'UDP', port: 6881, count: 50 }), flow(DAY, { protocol: 'UDP', port: 5060 }), flow(DAY, { protocol: 'UDP', port: 623 }), flow(DAY, { port: 6881 }), flow(DAY, { protocol: 'ICMP', port: null }), flow(DAY, { protocol: undefined, port: null })]);
  const t = week(db);
  assert.deepEqual([t.total.now, t.sharing.now], [5, 50]);
  assert.equal(t.series.reduce((s, r) => s + r.attempts, 0), 5);
  assert.equal(t.series.reduce((s, r) => s + r.sharing, 0), 50);
  assert.deepEqual(t.ports.map((p) => p.label).sort(), ['ICMP, no port', 'Internet phones (5060)', 'No port', 'Port 6881', 'Server management (623)']);
  for (const p of t.ports) assert.equal(log(db, { attempt: `port:${p.key}` }).length, p.now, p.label);
  assert.deepEqual([log(db, { attempt: 'all' }).length, log(db, { attempt: 'both' }).length], [5, 6]);
});

test('only blocked attempts from the internet count', () => {
  const t = week(setup([old(), flow(DAY, { action: 'allowed' }), flow(DAY, { direction: 'outgoing' }), flow(DAY, { kind: 'local' }), flow(DAY, { device: 'aa:bb' })]));
  assert.equal(t.total.now, 1);
});

test('days, weeks and hours cover the whole period without gaps', () => {
  const db = setup([old(), flow(DAY)]);
  for (const [days, unit] of [[1, 'hour'], [7, 'day'], [30, 'day'], [365, 'week']] as const) {
    const t = trends(db, NOW - days * DAY, NOW);
    assert.equal(t.unit, unit);
    assert.ok(t.series[0]!.t <= NOW - days * DAY && t.series.at(-1)!.end > NOW);
    t.series.slice(1).forEach((s, i) => assert.equal(s.t, t.series[i]!.end));
  }
  assert.equal(new Date(trends(db, NOW - 365 * DAY, NOW).series[3]!.t).getDay(), 1, 'weeks start on Monday');
});

test('says what stood out, and each item opens the same connections in the log', () => {
  const sweep = Array.from({ length: 25 }, (_, i) => flow(3 * DAY + i, { remote_ip: '198.51.100.4', port: 2000 + i, country: 'SE' }));
  const db = setup([old(), ...sweep, flow(DAY, { port: 37215, count: 40 }), flow(8 * DAY, { port: 80, count: 60 }), flow(8 * DAY, { port: 22, count: 5 })]);
  const t = week(db), say = t.facts.map((f: any) => f.type === 'port' ? `${f.key} ${f.before}>${f.now}` : f.type);
  assert.deepEqual(say, ['TCP/37215 0>40', 'sweep', 'peak', 'country', 'TCP/80 60>0']);
  const s = t.facts.find((f) => f.type === 'sweep') as any;
  assert.equal(s.ports, 25);
  assert.equal(log(db, { attempt: `ip:${s.ip}`, from: String(s.t), before: String(s.end) }).length, 25);
  assert.equal(log(db, { attempt: 'country:SE' }).length, 25);
});

test('quiet history has nothing that stood out', () => {
  const db = setup([old(), ...Array.from({ length: 14 }, (_, i) => flow(i * DAY + HOUR, { count: 10 }))]);
  assert.deepEqual(week(db).facts, []);
});

test('addresses that keep coming back are counted over at least 30 days', () => {
  const t = trends(setup([old(), ...[1, 5, 9, 29].map((d) => flow(d * DAY + HOUR)), flow(HOUR, { remote_ip: '203.0.113.8' })]), NOW - DAY, NOW);
  assert.deepEqual([t.days, t.returning.map((r) => [r.ip, r.days, r.attempts])], [30, [['203.0.113.9', 4, 4]]]);
});

test('works with no history, one device, and refuses an unknown filter', () => {
  const empty = week(openDb(':memory:'));
  assert.deepEqual([empty.total.now, empty.wanted, empty.facts, empty.comparable, empty.days], [0, null, [], false, 0]);
  assert.equal(week(setup([old(), flow(DAY), flow(DAY, { device: 'aa:bb' })]), 'aa:bb').total.now, 1);
  for (const bad of ['port:x', 'country:nl', 'ip:; DROP', 'nope']) assert.throws(() => log(openDb(':memory:'), { attempt: bad }), BadRequest);
});

test('weeks before the history starts do not make an ordinary week look busy', () => {
  const t = trends(setup(Array.from({ length: 28 }, (_, i) => flow(i * DAY, { count: 10 }))), NOW - 365 * DAY, NOW);
  assert.ok(!t.facts.some((f) => f.type === 'peak'));
});
