import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { api } from './api.ts';
import { saveDevices } from './collector.ts';
import { openDb } from './db.ts';

const MIN = 60_000, HOUR = 60 * MIN, NOW = 1_800_000_000_000;
const cam = { mac: 'aa', name: 'Porch camera' }, other = { mac: 'bb', name: 'Laptop' };
const at = (db: any, t: number, on: boolean, seen = 0) => saveDevices(db, on ? [cam, other] : [other], on ? [] : [{ ...cam, last_seen: seen / 1000 }], t);
const gaps = (db: any) => db.prepare("SELECT left_at, returned FROM absences WHERE device = 'aa' ORDER BY left_at").all().map((a: any) => [(a.left_at - NOW) / MIN, a.returned && (a.returned - NOW) / MIN]);
const setup = () => { const db = openDb(':memory:'); at(db, NOW, true); return db; };

test('records when a device leaves and returns, without an alert', () => {
  const db = setup();
  for (const m of [5, 60, 90]) at(db, NOW + m * MIN, false, NOW);
  assert.deepEqual(gaps(db), [[0, null]]);
  at(db, NOW + 95 * MIN, true); at(db, NOW + 96 * MIN, true);
  assert.deepEqual(gaps(db), [[0, 95]]);
  assert.equal((api(db, '/api/profile', new URLSearchParams('device=aa'), NOW + 2 * HOUR) as any).absences.length, 1);
  assert.equal((db.prepare('SELECT count(*) n FROM alerts').get() as any).n, 0);
});

test('a battery device that connects briefly between readings counts as seen', () => {
  const db = setup();
  at(db, NOW + HOUR, false, NOW); at(db, NOW + 23 * HOUR, false, NOW + 22 * HOUR); at(db, NOW + 30 * HOUR, false, NOW + 22 * HOUR);
  assert.deepEqual(gaps(db), [[0, 1320], [1320, null]]);
});

test('last seen never moves backwards, and a missing time is not treated as 1970', () => {
  const db = setup(); at(db, NOW + MIN, false, 0); at(db, NOW + 2 * MIN, false, 0);
  assert.deepEqual(gaps(db), [[0, null]]);
});

test('alerts that are now page findings are cleared once, and the rest are left waiting', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dash-'));
  try {
    const old = openDb(dir); old.exec('CREATE TABLE watched (device TEXT PRIMARY KEY, minutes INTEGER, added INTEGER)');
    for (const [id, kind, severity] of [['1', 'offline', 'warning'], ['2', 'dns', 'warning'], ['3', 'peers', 'warning'], ['4', 'behaviour', 'critical'], ['5', 'checkin', 'warning'], ['6', 'checkin', 'critical'], ['7', 'threat', 'warning'], ['8', 'scan', 'critical'], ['9', 'listed', 'critical']])
      old.prepare('INSERT INTO alerts (id, kind, severity) VALUES (?, ?, ?)').run(id!, kind!, severity!);
    old.close();
    const db = openDb(dir);
    assert.deepEqual((db.prepare('SELECT id FROM alerts WHERE dismissed = 0 ORDER BY id').all() as any[]).map((a) => a.id), ['6', '7', '8', '9']);
    assert.equal((db.prepare('SELECT count(*) n FROM alerts').get() as any).n, 9, 'kept as history');
    assert.equal(db.prepare("SELECT 1 FROM sqlite_master WHERE name = 'watched'").get(), undefined);
    db.close();
  } finally { rmSync(dir, { recursive: true }); }
});
