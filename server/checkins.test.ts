import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api } from './api.ts';
import { expect, validKey } from './behaviour.ts';
import { checkCheckins, rhythm } from './checkins.ts';
import { openDb, saveFlows } from './db.ts';
import type { Flow } from './flow.ts';
import { forgetLists, LISTS, loadList } from './threatlists.ts';

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR, NOW = Date.UTC(2026, 5, 15, 12);
let n = 0, seed = 7;
const random = () => (seed = (seed * 16807) % 2147483647) / 2147483647;
const beats = (from: number, count: number, every: number, vary = 0) => { const out = [from]; while (out.length < count) out.push(out.at(-1)! + every * (1 + (random() * 2 - 1) * vary)); return out.map(Math.round); };
const flow = (time: number, o: Partial<Flow> = {}): Flow => ({
  id: `c${n++}`, time, duration: 0, count: 1, kind: 'external', direction: 'outgoing', action: 'allowed', risk: 'low', protocol: 'TCP', port: 443, service: null,
  device: 'aa:bb', device_name: 'Camera', device_ip: null, device_network: null, remote_ip: '203.0.113.9', remote_name: null, domain: null, site: null, country: 'NL',
  app: null, bytes: 100, up: 40, policy: null, policy_type: null, threat: null, threat_category: null, ...o,
} as Flow);
const watching = (since: number) => { const db = openDb(':memory:'); db.prepare("INSERT INTO wan VALUES (?, 'ok', 1, 1, null)").run(since); return db; };
const alerts = (db: any) => db.prepare('SELECT * FROM alerts ORDER BY id').all() as any[];
const list = (db: any, now = NOW) => (api(db, '/api/checkins', new URLSearchParams(), now) as any);

test('steady contact is found even when the timing varies or some are missed, and irregular use is not', () => {
  assert.equal(rhythm(beats(NOW, 40, 5 * MIN))!.every, 5 * MIN);
  assert.ok(rhythm(beats(NOW, 100, 5 * MIN, 0.3)));
  assert.ok(rhythm(beats(NOW, 100, 5 * MIN, 0.1).filter((_, i) => i % 5)));
  assert.equal(rhythm(Array.from({ length: 60 }, () => NOW + random() * DAY)), null);
  assert.equal(rhythm(beats(NOW, 9, HOUR)), null, 'too few');
  assert.equal(rhythm(beats(NOW, 50, MIN)), null, 'under two hours');
  assert.equal(rhythm(beats(NOW, 40, 5 * MIN).flatMap((t) => [t, t + 2_000]))!.contacts, 40, 'several at once count once');
});

test('uses when each connection began, not when it ended', () => {
  const db = watching(NOW - 30 * DAY);
  saveFlows(db, beats(NOW - 5 * HOUR, 60, 5 * MIN).map((t) => { const duration = Math.round(random() * 4 * MIN); return flow(t + duration, { duration }); }));
  checkCheckins(db, NOW);
  assert.equal(list(db).rows[0].regular, 1);
});

test('what was already happening is listed quietly, and a new one alerts once', () => {
  const db = watching(NOW - 30 * DAY);
  saveFlows(db, beats(NOW - 10 * HOUR, 60, 10 * MIN).map((t) => flow(t)));
  checkCheckins(db, NOW);
  assert.deepEqual([list(db).rows.length, alerts(db).length], [1, 0]);
  const later = NOW + 2 * DAY;
  saveFlows(db, [...beats(later - 5 * HOUR, 60, 5 * MIN).map((t) => flow(t, { remote_ip: '198.51.100.4', domain: 'new.example', site: 'new.example' })), ...beats(later - 5 * HOUR, 30, 10 * MIN).map((t) => flow(t))]);
  checkCheckins(db, later); checkCheckins(db, later + 5 * MIN);
  assert.deepEqual(alerts(db).map((a) => [a.title, a.severity]), [['New regular check-in', 'warning']]);
  assert.match(alerts(db)[0].detail, /^Camera contacts new\.example about every 5 minutes: 60 times over 5 hours\. First seen contacting 198\.51\.100\.4 on 17 Jun$/);
  assert.deepEqual(list(db, later).rows.map((r: any) => [r.dest, r.new, r.running]).sort(), [['203.0.113.9', 0, true], ['new.example', 1, true]]);
  assert.equal(list(db, later + 3 * HOUR).rows.some((r: any) => r.running), false);
});

test('an old check-in that had stopped is not taken for a new one', () => {
  const db = watching(NOW - 30 * DAY);
  saveFlows(db, beats(NOW - 12 * DAY, 60, 5 * MIN).map((t) => flow(t)));
  checkCheckins(db, NOW);
  saveFlows(db, beats(NOW + DAY, 60, 5 * MIN).map((t) => flow(t)));
  checkCheckins(db, NOW + DAY + 6 * HOUR);
  assert.deepEqual([list(db).rows.length, alerts(db).length], [1, 0]);
});

test('nothing alerts in the first week, except a threat list match, even if expected', () => {
  forgetLists(); loadList({ ...LISTS[0]!, least: 1 }, '{"cidr":"203.0.113.0/24"}'); loadList({ ...LISTS[2]!, least: 1 }, '198.51.100.4\n');
  const db = watching(NOW - 3 * DAY);
  checkCheckins(db, NOW - DAY);
  expect(db, 'aa:bb', 'checkin:203.0.113.9', 1);
  saveFlows(db, beats(NOW - 5 * HOUR, 60, 5 * MIN).flatMap((t) => ['203.0.113.9', '198.51.100.4', '192.0.2.1'].map((remote_ip) => flow(t, { remote_ip, action: 'blocked' }))));
  checkCheckins(db, NOW); checkCheckins(db, NOW + 5 * MIN);
  assert.deepEqual(alerts(db).map((a) => [a.title, a.severity]), [['Regular check-in to something on a threat list: Spamhaus DROP', 'critical']]);
  assert.match(alerts(db)[0].detail, /all blocked/);
  // The same pattern carrying on after the first week is still not new.
  checkCheckins(db, NOW + 5 * DAY); assert.equal(alerts(db).length, 1);
  forgetLists();
});

test('a check-in marked as expected raises nothing', () => {
  const db = watching(NOW - 30 * DAY);
  checkCheckins(db, NOW - DAY);
  assert.ok(validKey('checkin:203.0.113.9') && validKey('checkin:2001:db8::1') && !validKey('checkin:<b>'));
  expect(db, 'aa:bb', 'checkin:203.0.113.9', 1);
  saveFlows(db, beats(NOW - 5 * HOUR, 60, 5 * MIN).map((t) => flow(t)));
  checkCheckins(db, NOW);
  assert.deepEqual([list(db).rows[0].expected, alerts(db).length], [1, 0]);
});
