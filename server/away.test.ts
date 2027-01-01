import { test } from 'node:test';
import assert from 'node:assert/strict';
import { api } from './api.ts';
import { kindOf, watch } from './away.ts';
import { saveDevices } from './collector.ts';
import { openDb } from './db.ts';
import { dismiss } from './threats.ts';

const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR, NOW = Date.now() - 2 * DAY;
const cam = { mac: 'aa', name: 'Porch camera' }, other = { mac: 'bb', name: 'Laptop' };
const at = (db: any, t: number, on: boolean, seen = 0) => saveDevices(db, on ? [cam, other] : [other], on ? [] : [{ ...cam, last_seen: seen / 1000 }], t);
const alerts = (db: any) => db.prepare("SELECT severity, title, detail, dismissed FROM alerts WHERE kind = 'offline'").all().map((a: any) => [a.severity, a.title, a.detail, !!a.dismissed]);
const gaps = (db: any) => db.prepare("SELECT left_at, returned FROM absences WHERE device = 'aa' ORDER BY left_at").all().map((a: any) => [(a.left_at - NOW) / MIN, a.returned && (a.returned - NOW) / MIN]);
const get = (db: any, path: string, q = '') => api(db, path, new URLSearchParams(q)) as any;
const setup = (minutes?: number) => { const db = openDb(':memory:'); at(db, NOW, true); if (minutes) assert.ok(watch(db, 'aa', minutes, NOW)); return db; };

test('a chosen device that stays away raises one alert, which changes when it returns', () => {
  const db = setup(30);
  at(db, NOW + 29 * MIN, false, NOW); assert.deepEqual(alerts(db), [], 'still within its limit');
  for (const m of [30, 31, 90]) at(db, NOW + m * MIN, false, NOW);
  assert.deepEqual(alerts(db), [['warning', 'Offline: Porch camera', 'Not seen on your network for longer than the 30 minutes you allow', false]]);
  at(db, NOW + 95 * MIN, true); at(db, NOW + 96 * MIN, true);
  assert.deepEqual(alerts(db), [['good', 'Back online: Porch camera', 'It was away for 1 hour 35 minutes', false]]);
  assert.deepEqual(gaps(db), [[0, 95]]);
});

test('devices nobody chose are recorded but raise nothing', () => {
  const db = setup(); at(db, NOW + DAY, false, NOW);
  assert.deepEqual(alerts(db), []); assert.deepEqual(gaps(db), [[0, null]]);
});

test('a dismissed alert stays quiet until the device goes missing again', () => {
  const db = setup(30);
  at(db, NOW + HOUR, false, NOW); dismiss(db, null, NOW + HOUR);
  at(db, NOW + 2 * HOUR, false, NOW); at(db, NOW + 3 * HOUR, true); assert.equal(alerts(db)[0][3], true);
  at(db, NOW + 4 * HOUR, false, NOW + 3 * HOUR); assert.deepEqual(alerts(db).map((a: any) => [a[0], a[3]]), [['warning', false]]);
});

test('a battery device that connects briefly between readings counts as seen', () => {
  const db = setup(1440);
  at(db, NOW + HOUR, false, NOW); at(db, NOW + 23 * HOUR, false, NOW + 22 * HOUR); at(db, NOW + 30 * HOUR, false, NOW + 22 * HOUR);
  assert.deepEqual(alerts(db), []); assert.deepEqual(gaps(db), [[0, 1320], [1320, null]]);
  at(db, NOW + 47 * HOUR, false, NOW + 22 * HOUR); assert.equal(alerts(db).length, 1);
});

test('choosing a device already missing alerts at once, and changing its limit never says it came back', () => {
  const db = setup(); at(db, NOW + 2 * HOUR, false, NOW);
  watch(db, 'aa', 60, NOW + 2 * HOUR); assert.equal(alerts(db)[0][0], 'warning');
  watch(db, 'aa', 1440, NOW + 2 * HOUR); assert.deepEqual(alerts(db), []);
  watch(db, 'aa', 60, NOW + 2 * HOUR); watch(db, 'aa', 0, NOW + 2 * HOUR); assert.deepEqual(alerts(db), []);
});

test('last seen never moves backwards, and a missing time is not treated as 1970', () => {
  const db = setup(30); at(db, NOW + MIN, false, 0); at(db, NOW + 2 * MIN, false, 0);
  assert.deepEqual(gaps(db), [[0, null]]); assert.deepEqual(alerts(db), []);
});

test('suggests clear kinds of device, with room for how long each is usually away', () => {
  const db = setup(); const list = () => get(db, '/api/away').suggested.map((s: any) => [s.id, s.kind, s.minutes]);
  assert.deepEqual(list(), [['aa', 'Camera', 30]]);
  at(db, NOW + 3 * HOUR, false, NOW); at(db, NOW + 3 * HOUR, true); assert.deepEqual(list(), [['aa', 'Camera', 720]]);
  watch(db, 'aa', 0); assert.deepEqual(list(), [], 'left out for good'); assert.equal(get(db, '/api/away').others.length, 2);
  watch(db, 'aa', 60); assert.deepEqual(get(db, '/api/away').watched.map((w: any) => [w.id, w.minutes]), [['aa', 60]]);
  const p = get(db, '/api/profile', 'device=aa'); assert.equal(p.watching, 60); assert.equal(p.absences.length, 1);
  for (const [name, kind] of [['Nest Protect 1', 'Smoke alarm'], ['C250 1', 'Camera'], ['H200 1', 'Smart home hub'], ['Nest Hub', undefined], ['iPhone', undefined], ['Camille phone', undefined]] as const) assert.equal(kindOf(name, null)?.[0], kind, name);
  assert.equal(kindOf('Box', 'Synology Incorporated')?.[0], 'Storage');
});

test('only accepts known devices and times', () => {
  const db = setup();
  for (const [d, m] of [['zz', 30], ['aa', 7], ['aa', NaN], ['aa', -1]] as const) assert.equal(watch(db, d, m), false);
});
