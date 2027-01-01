process.env.TZ = 'UTC';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api, BadRequest } from './api.ts';
import { addAlert, openDb, saveFlows, setMeta } from './db.ts';
import type { Flow } from './flow.ts';

const SEC = 1000, MIN = 60 * SEC, HOUR = 60 * MIN, DAY = 24 * HOUR, NOW = Date.UTC(2026, 5, 15, 12), AT = NOW - 2 * HOUR;
let n = 0;
// Given by when it started, as the timeline shows it.
const flow = (start: number, o: Partial<Flow> = {}): Flow => {
  const duration = o.duration ?? 0;
  return { id: `l${n++}`, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'TCP', port: 443, service: null,
    device: 'aa:bb', device_name: 'Laptop', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
    app: null, bytes: 100, up: 40, policy: null, policy_type: null, threat: null, threat_category: null, ...o, duration, time: start + duration } as Flow;
};
const named = (site: string, ip: string, o: Partial<Flow> = {}) => ({ site, domain: `www.${site}`, remote_ip: ip, ...o });
const setup = (rows: Flow[]) => { const db = openDb(':memory:'); setMeta(db, 'flows_until', NOW); saveFlows(db, rows); return db; };
const get = (db: any, q: Record<string, string>) => api(db, '/api/timeline', new URLSearchParams(q), NOW) as any;
const log = (db: any, q: Record<string, string>) => (api(db, '/api/flows', new URLSearchParams({ range: '1y', ...q }), NOW) as any).rows;
const event = flow(AT, { direction: 'incoming', action: 'blocked', remote_ip: '198.51.100.4', port: 54462, risk: 'medium', policy: 'Bad list', threat: 'Bad list' });

test('lists what was open around the event, in order, and folds away routine traffic', () => {
  const db = setup([event, flow(AT - 3 * SEC, named('video.example', '203.0.113.1')), flow(AT - 20 * MIN, { ...named('long.example', '203.0.113.2'), duration: 10 * MIN }), flow(AT - 20 * MIN, named('over.example', '203.0.113.3')),
    flow(AT + 5 * MIN, { ...named('late.example', '203.0.113.5'), duration: 2 * HOUR - 5 * MIN }), flow(AT + 16 * MIN, named('after.example', '203.0.113.6')), flow(AT + MIN, { kind: 'gateway', remote_ip: '10.0.0.1', port: 53 }), flow(AT, { device: 'cc:dd', device_name: 'Phone' })]);
  const t = get(db, { flow: event.id });
  assert.deepEqual(t.rows.map((r: any) => [r.label, r.minor]), [['www.long.example', false], ['www.video.example', false], ['10.0.0.1', true], ['www.late.example', false]]);
  assert.deepEqual([t.at, t.home, t.name, t.event.flow.ip], [AT, false, 'Laptop', '198.51.100.4']);
});

test('connections to one place are grouped, but never across the event', () => {
  const db = setup([event, ...[-3, -2, 2].map((m) => flow(AT + m * MIN, named('a.example', '203.0.113.1', { bytes: 10 }))), flow(AT - MIN, named('a.example', '203.0.113.1', { action: 'blocked' }))]);
  assert.deepEqual(get(db, { flow: event.id }).rows.map((r: any) => [r.t - AT, r.rows, r.bytes, r.blocked]), [[-3 * MIN, 2, 20, false], [-MIN, 1, 100, true], [2 * MIN, 1, 10, false]]);
});

test('each row opens exactly its connections in the log', () => {
  const db = setup([event, ...[-3, -2, 2].map((m) => flow(AT + m * MIN, named('a.example', '203.0.113.1', { duration: 30 * SEC }))), flow(AT - MIN, named('a.example.org', '203.0.113.2')), flow(AT - MIN, { remote_ip: '203.0.113.77' }), flow(AT - MIN, { remote_ip: '203.0.113.7' })]);
  for (const r of get(db, { flow: event.id }).rows) {
    assert.equal(log(db, { device: r.device, place: r.place, action: r.blocked ? 'blocked' : 'allowed', kind: r.incoming ? 'incoming' : 'outgoing', from: String(r.first), before: String(r.end + 1) }).length, r.rows, r.label);
  }
});

test('says what the device did just before, and where else the address appeared', () => {
  const same = { direction: 'incoming', action: 'blocked', remote_ip: '198.51.100.4' } as const;
  const db = setup([event, flow(AT - 3 * SEC, named('video.example', '203.0.113.1')), flow(AT - 30 * SEC, named('older.example', '203.0.113.2')), flow(AT - DAY, { ...same, device: 'cc:dd', count: 2 }), flow(AT + 2 * MIN, { action: 'blocked', remote_ip: '203.0.113.50', count: 4 })]);
  const f = get(db, { flow: event.id }).facts;
  assert.deepEqual(f.map((x: any) => x.type), ['before', 'blocked', 'never', 'others']);
  assert.deepEqual([f[0].label, f[0].seconds, f[0].owner, f[1].n, f[1].devices, f[3].n], ['www.video.example', 3, null, 3, 2, 4]);
  assert.deepEqual(get(setup([event]), { flow: event.id }).facts.map((x: any) => x.type), ['once', 'never']);
});

test('the whole home shows only what stands out until opened up', () => {
  const db = setup([event, flow(AT, named('a.example', '203.0.113.1', { device: 'cc:dd', device_name: 'Phone' })), flow(AT + MIN, { device: 'cc:dd', action: 'blocked', remote_ip: '203.0.113.3' }), flow(AT + MIN, { device: 'cc:dd', remote_ip: '198.51.100.4' }), flow(AT + 2 * MIN, { device: 'cc:dd', remote_ip: '203.0.113.60' })]);
  const t = get(db, { flow: event.id, home: '1' });
  assert.deepEqual(t.rows.map((r: any) => [r.label, r.minor]), [['www.a.example', true], ['203.0.113.3', false], ['198.51.100.4', false], ['203.0.113.60', true]]);
});

test('marks the first visit to a named place once the dashboard has recorded for a week', () => {
  const db = setup([flow(AT - 20 * DAY), event, flow(AT - 9 * DAY, named('known.example', '203.0.113.1')), flow(AT - MIN, named('known.example', '203.0.113.1')), flow(AT + MIN, named('new.example', '203.0.113.2')), flow(AT + MIN, { remote_ip: '203.0.113.3' })]);
  const fresh = () => get(db, { flow: event.id }).rows.map((r: any) => [r.label, r.fresh]);
  assert.ok(fresh().every((r: any) => !r[1]), 'history from before the dashboard ran is too thin to tell');
  db.prepare("INSERT INTO wan (time, status) VALUES (?, 'ok')").run(AT - 10 * DAY);
  assert.deepEqual(fresh(), [['www.known.example', false], ['www.new.example', true], ['203.0.113.3', false]]);
});

test('opens from an alert, a finding, or the moment that made a day unusual', () => {
  const start = flow(AT, { remote_ip: '203.0.113.20', port: 23, duration: 5 * MIN, country: 'SE' }), big = flow(AT - HOUR, { up: 9e9, remote_ip: '203.0.113.21' });
  const db = setup([event, start, big]);
  addAlert(db, { id: 'a', time: AT, kind: 'threat', severity: 'warning', title: 'Blocked: Bad list', detail: '', device: 'aa:bb' });
  addAlert(db, { id: 'net', time: AT + MIN, kind: 'internet', severity: 'critical', title: 'Internet problem', detail: '' });
  addAlert(db, { id: 'else', time: AT + MIN, kind: 'device', severity: 'warning', title: 'New device', detail: '', device: 'cc:dd' });
  assert.equal(get(db, { alert: 'a' }).event.flow.id, event.id);
  assert.deepEqual(get(db, { alert: 'a' }).rows.filter((r: any) => r.type === 'alert').map((r: any) => r.id), ['net']);
  const net = get(db, { alert: 'net' });
  assert.deepEqual([net.home, net.event.flow, net.event.title, net.at], [true, null, 'Internet problem', AT + MIN]);
  assert.equal(get(db, { at: String(AT), ip: '203.0.113.20' }).event.flow.id, start.id, 'by its start');
  assert.equal(get(db, { at: String(start.time), ip: '203.0.113.20', device: 'aa:bb' }).event.flow.id, start.id, 'by its end');
  const day = { device: 'aa:bb', day: String(Date.UTC(2026, 5, 15)) };
  assert.equal(get(db, { ...day, key: 'country:SE' }).event.flow.id, start.id);
  assert.equal(get(db, { ...day, key: 'up' }).event.flow.id, big.id);
});

test('shows a device leaving and returning', () => {
  const db = setup([event]);
  db.prepare('INSERT INTO absences VALUES (?, ?, ?), (?, ?, NULL)').run('aa:bb', AT - HOUR, AT + MIN, 'cc:dd', AT);
  assert.deepEqual(get(db, { flow: event.id }).rows.map((r: any) => r.type), ['returned']);
  assert.deepEqual(get(db, { flow: event.id, home: '1' }).rows.map((r: any) => r.type), ['left', 'returned']);
});

test('warns when the gateway had already dropped the detail, or the period is not over', () => {
  const old = flow(NOW - 5 * DAY, { action: 'blocked' }), db = setup([old, event]);
  assert.deepEqual([get(db, { flow: old.id }).detailed, get(db, { flow: event.id }).detailed], [false, true]);
  db.prepare("INSERT INTO wan (time, status) VALUES (?, 'ok')").run(old.time + 10 * HOUR);
  assert.equal(get(db, { flow: old.id }).detailed, true);
  assert.equal(get(db, { flow: event.id }).unfinished, false);
  setMeta(db, 'flows_until', AT + MIN);
  assert.equal(get(db, { flow: event.id }).unfinished, true);
});

test('refuses an event that is gone, and a length it does not offer', () => {
  const db = setup([event]);
  for (const q of [{}, { flow: 'nope' }, { alert: 'nope' }, { flow: event.id, mins: '9999' }] as Record<string, string>[]) assert.throws(() => get(db, q), BadRequest);
});
