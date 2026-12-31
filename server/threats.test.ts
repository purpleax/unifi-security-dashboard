import { test } from 'node:test';
import assert from 'node:assert/strict';
import { openDb, saveFlows, setMeta } from './db.ts';
import type { Flow } from './flow.ts';
import { dismiss, foldOldAlerts, threatAlerts } from './threats.ts';

const DAY = 86_400_000, NOW = Date.UTC(2026, 5, 15, 12);
let n = 0;
const hit = (o: Partial<Flow> = {}): Flow => ({
  id: `t${n++}`, time: NOW, duration: 0, count: 1, kind: 'external', direction: 'incoming', action: 'blocked', risk: 'medium', protocol: 'TCP', port: 22, service: null,
  device: 'aa:bb', device_name: 'NAS', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 0, up: null, policy: 'Bad address list', policy_type: null, threat: `Bad address list group ${n}`, threat_category: null, ...o,
} as Flow);
const add = (db: any, ...rows: Flow[]) => { saveFlows(db, rows); threatAlerts(db, rows); };
const alerts = (db: any) => db.prepare('SELECT * FROM alerts ORDER BY id').all() as any[];

test('blocked threats share one alert per device and rule, counted once however often they are read', () => {
  const db = openDb(':memory:'), rows = [hit({ time: NOW - 2 * DAY, count: 3 }), hit({ time: NOW - DAY }), hit({ remote_ip: '203.0.113.10' })];
  add(db, ...rows); add(db, ...rows);
  assert.equal(alerts(db).length, 1);
  assert.deepEqual([alerts(db)[0].title, alerts(db)[0].severity, alerts(db)[0].time], ['Blocked: Bad address list', 'warning', NOW]);
  assert.match(alerts(db)[0].detail, /^5 attempts since 13 Jun\. Latest: 203\.0\.113\.10 tried to reach NAS$/);
  add(db, hit({ device: 'cc:dd', device_name: 'TV' }), hit({ policy: 'Other rule' }), hit({ risk: 'low', policy: 'Quiet rule' }));
  assert.equal(alerts(db).length, 3);
});

test('a threat that got through keeps its own critical alert each hour', () => {
  const db = openDb(':memory:');
  add(db, hit(), hit({ action: 'allowed', threat: 'X' }), hit({ action: 'allowed', threat: 'X', time: NOW + 2 * 3_600_000 }));
  assert.deepEqual(alerts(db).map((a) => [a.title.split(':')[0], a.severity]), [['Blocked', 'warning'], ['Allowed', 'critical'], ['Allowed', 'critical']]);
});

test('a dismissed threat stays quiet for a week, unless it becomes high risk', () => {
  const db = openDb(':memory:'), open = () => alerts(db).filter((a) => !a.dismissed).length;
  add(db, hit()); dismiss(db, null, NOW + 1);
  add(db, hit({ time: NOW + 6 * DAY })); assert.equal(open(), 0);
  assert.match(alerts(db)[0].detail, /^2 attempts/, 'still counted');
  add(db, hit({ time: NOW + 8 * DAY })); assert.equal(open(), 1);
  dismiss(db, alerts(db)[0].id, NOW + 8 * DAY);
  add(db, hit({ time: NOW + 9 * DAY, risk: 'high' })); assert.deepEqual([open(), alerts(db)[0].severity], [1, 'critical']);
  dismiss(db, null, NOW + 9 * DAY);
  add(db, hit({ time: NOW + 10 * DAY, risk: 'high' })); assert.equal(open(), 0, 'only a rise in risk brings it back early');
});

test('old hourly alerts fold into one, and stay dismissed if they all were', () => {
  const db = openDb(':memory:');
  saveFlows(db, [hit(), hit({ time: NOW - DAY }), hit({ device: 'cc:dd' })]);
  const old = db.prepare("INSERT INTO alerts (id, time, kind, severity, title, detail, dismissed, device) VALUES (?, ?, 'threat', 'warning', ?, '', ?, ?)");
  old.run('threat:aa:bb:x:1', NOW, 'Blocked: Bad address list', 1, 'aa:bb'); old.run('threat:aa:bb:y:2', NOW, 'Blocked: Bad address list', 0, 'aa:bb');
  old.run('threat:cc:dd:x:1', NOW, 'Blocked: Bad address list', 1, 'cc:dd');
  old.run('threat:aa:bb:z:3', NOW, 'Allowed: Bad address list', 0, 'aa:bb'); old.run('threat:ee:ff:x:1', NOW, 'Blocked: No records left', 0, 'ee:ff');
  foldOldAlerts(db, NOW);
  assert.deepEqual(alerts(db).map((a) => [a.id, !!a.dismissed]), [['blocked:aa:bb:Bad address list', false], ['blocked:cc:dd:Bad address list', true], ['threat:aa:bb:z:3', false], ['threat:ee:ff:x:1', false]]);
  setMeta(db, 'x', 1); foldOldAlerts(db, NOW); assert.equal(alerts(db).length, 4);
});
